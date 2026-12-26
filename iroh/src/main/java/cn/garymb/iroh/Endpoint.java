package cn.garymb.iroh;

import tech.kwik.core.QuicClientConnection;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.QuicStream;
import tech.kwik.core.impl.QuicConnectionImpl;
import tech.kwik.core.server.ApplicationProtocolConnection;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnection;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnector;
import tech.kwik.core.socket.SharedEndpoint;

import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.URI;
import java.security.cert.CertificateException;
import org.threeten.bp.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * An iroh-compatible endpoint: QUIC with iroh's mutually authenticated Ed25519 raw-public-key TLS, over a UDP socket
 * and relay paths. It dials the relay addresses and direct addresses carried by an {@link EndpointAddr}.
 *
 * This Android port implements the endpoint features needed for YGOPro3: relays, direct UDP, QUIC address discovery
 * and best-effort port mapping (PCP, NAT-PMP, UPnP), and no .so is loaded. Relays are required for contacting peers
 * behind NAT.
 */
public final class Endpoint implements AutoCloseable {

	private static final Logger LOG = Logger.getLogger(Endpoint.class.getName());
	// Multipath (draft-ietf-quic-multipath): path IDs 0..7, the eight concurrent paths iroh allows.
	static final long DEFAULT_MAX_PATH_ID = 7;
	// How long to wait for the peer's connection IDs before giving up on opening an extra path.
	private static final Duration EXTRA_PATH_WAIT = Duration.ofSeconds(5);
	private static final Duration MAX_IDLE_TIMEOUT = Duration.ofSeconds(30);
	// Direct paths get a head start, so the relay is only used when they do not work.
	private static final Duration RELAY_DELAY = Duration.ofMillis(250);
	public static final long DEFAULT_STREAM_RECEIVE_WINDOW = 2 * 1024 * 1024;

	private final SecretKey secretKey;
	private final IrohSocket socket;
	private final ServerConnector server;
	private final Duration timeout;
	private final X509TrustManager relayTrustManager;
	private final long streamReceiveWindow;
	private final long maxPathId;
	private final int maxBidirectionalStreams;
	private final int maxUnidirectionalStreams;
	private final boolean blockOnRelay;
	private final int configuredBindPort;
	private final Map<URI, RelayTransport> relays = new ConcurrentHashMap<>();
	private final Map<ConnectionKey, CompletableFuture<QuicClientConnection>> connections = new ConcurrentHashMap<>();

	private static final class ConnectionKey {
		private final EndpointId remote;
		private final String alpn;

		private ConnectionKey(EndpointId remote, String alpn) {
			this.remote = remote;
			this.alpn = alpn;
		}

		@Override
		public boolean equals(Object o) {
			if (this == o) {
				return true;
			}
			if (!(o instanceof ConnectionKey)) {
				return false;
			}
			ConnectionKey other = (ConnectionKey) o;
			return remote.equals(other.remote) && alpn.equals(other.alpn);
		}

		@Override
		public int hashCode() {
			return 31 * remote.hashCode() + alpn.hashCode();
		}
	}
	private volatile URI homeRelay;
	private volatile DirectAddressDiscovery discovery;
	private volatile boolean closed;

	private Endpoint(Builder builder, IrohSocket socket, ServerConnector server) {
		this.secretKey = builder.secretKey;
		this.socket = socket;
		this.server = server;
		this.timeout = builder.timeout;
		this.relayTrustManager = builder.relayTrustManager;
		this.streamReceiveWindow = builder.streamReceiveWindow;
		this.maxPathId = builder.maxPathId;
		this.maxBidirectionalStreams = builder.maxBidirectionalStreams;
		this.maxUnidirectionalStreams = builder.maxUnidirectionalStreams;
		this.blockOnRelay = builder.blockOnRelay;
		this.configuredBindPort = builder.bindAddress.getPort();
	}

	public static Builder builder(SecretKey secretKey) {
		return new Builder(secretKey);
	}

	public static final class Builder {
		private final SecretKey secretKey;
		private InetSocketAddress bindAddress = new InetSocketAddress(0);
		private final Map<String, ProtocolHandler> protocols = new LinkedHashMap<>();
		private final List<PacketTransport> transports = new ArrayList<>();
		private final List<URI> relayUrls = new ArrayList<>();
		private X509TrustManager relayTrustManager;
		private Duration timeout = Duration.ofSeconds(10);
		private long streamReceiveWindow = DEFAULT_STREAM_RECEIVE_WINDOW;
		private long maxPathId = DEFAULT_MAX_PATH_ID;
		private int maxBidirectionalStreams = 100;
		private int maxUnidirectionalStreams = 100;
		private boolean blockOnRelay = true;

		private Builder(SecretKey secretKey) {
			this.secretKey = secretKey;
		}

		public Builder bind(InetSocketAddress bindAddress) {
			this.bindAddress = bindAddress;
			return this;
		}

		public Builder protocol(String alpn, ProtocolHandler handler) {
			protocols.put(alpn, handler);
			return this;
		}

		public Builder transport(PacketTransport transport) {
			transports.add(transport);
			return this;
		}

		/** Candidate home relays; the first that accepts the connection becomes the home relay. */
		public Builder relays(List<URI> relayUrls) {
			this.relayUrls.addAll(relayUrls);
			return this;
		}

		/** Trust manager for the relays' TLS certificates, when not the default trust store. */
		public Builder relayTrustManager(X509TrustManager trustManager) {
			this.relayTrustManager = trustManager;
			return this;
		}

		/** Flow control credit per stream; the connection gets ten times this. */
		public Builder streamReceiveWindow(long bytes) {
			this.streamReceiveWindow = bytes;
			return this;
		}

		/** The highest multipath path ID the peer may use. */
		public Builder maxPathId(long maxPathId) {
			this.maxPathId = maxPathId;
			return this;
		}

		public Builder timeout(Duration timeout) {
			this.timeout = timeout;
			return this;
		}

		/**
		 * Whether {@link #build()} waits for one of the candidate relays to authenticate. When false, the endpoint
		 * returns as soon as it is bound and connects to the relays in the background; call {@link #awaitOnline} to
		 * wait explicitly, as iroh's {@code Endpoint::online} does.
		 */
		public Builder blockOnRelay(boolean block) {
			this.blockOnRelay = block;
			return this;
		}

		/** How many bidirectional streams a peer may open at once; YGOPro3 uses 1. */
		public Builder maxBidirectionalStreams(int max) {
			if (max < 0) {
				throw new IllegalArgumentException("negative stream count");
			}
			this.maxBidirectionalStreams = max;
			return this;
		}

		/** How many unidirectional streams a peer may open at once; YGOPro3 uses 0. */
		public Builder maxUnidirectionalStreams(int max) {
			if (max < 0) {
				throw new IllegalArgumentException("negative stream count");
			}
			this.maxUnidirectionalStreams = max;
			return this;
		}

		public Endpoint build() throws IOException {
			IrohSocket socket = new IrohSocket(bindAddress);
			transports.forEach(socket::addTransport);
			ServerConnector server;
			ServerConnectionConfig.Builder config = ServerConnectionConfig.builder()
					.maxIdleTimeoutInSeconds((int) MAX_IDLE_TIMEOUT.getSeconds())
					.multipath(maxPathId)
					.maxOpenPeerInitiatedBidirectionalStreams(maxBidirectionalStreams)
					.maxOpenPeerInitiatedUnidirectionalStreams(maxUnidirectionalStreams)
					.maxBidirectionalStreamBufferSize(streamReceiveWindow)
					.maxUnidirectionalStreamBufferSize(streamReceiveWindow)
					.maxConnectionBufferSize(10 * streamReceiveWindow);
			try {
				server = ServerConnector.builder()
						.withSocket(socket)
						.withLogger(kwikLogger())
						.withRawPublicKey(secretKey.keyPair())
						// iroh authenticates every client, and accepts any key: authorisation is up to the protocol.
						.requireClientRawPublicKey(key -> true)
						.withConfiguration(config.build())
						.build();
			}
			catch (CertificateException e) {
				socket.close();
				throw new IllegalStateException(e);
			}
			Endpoint endpoint = new Endpoint(this, socket, server);
			protocols.forEach((alpn, handler) -> server.registerApplicationProtocol(alpn, endpoint.new Factory(handler)));
			server.start();
			try {
				endpoint.start(relayUrls);
			}
			catch (RuntimeException e) {
				endpoint.close();
				throw e;
			}
			return endpoint;
		}
	}

	public static Endpoint bind(SecretKey secretKey, InetSocketAddress bindAddress, Map<String, ProtocolHandler> protocols)
			throws IOException {
		return bind(secretKey, bindAddress, protocols, Collections.emptyList());
	}

	public static Endpoint bind(SecretKey secretKey, InetSocketAddress bindAddress, Map<String, ProtocolHandler> protocols,
								List<PacketTransport> transports) throws IOException {
		Builder builder = builder(secretKey).bind(bindAddress);
		protocols.forEach(builder::protocol);
		transports.forEach(builder::transport);
		return builder.build();
	}

	private void start(List<URI> relayUrls) {
		// iroh starts address discovery and port mapping as soon as the endpoint is bound, independently of the
		// relay connection; both keep retrying in the background and only refine the direct addresses.
		discovery = new DirectAddressDiscovery(this, server.getSharedEndpoint(), relayTrustManager, relayUrls,
				socket.getLocalAddress(), socket.getLocalPort(), configuredBindPort);
		discovery.start();
		if (!relayUrls.isEmpty()) {
			connectHomeRelay(relayUrls);
		}
	}

	/** Connects to all candidate relays at once and keeps the first to authenticate, as a latency estimate. */
	private void connectHomeRelay(List<URI> relayUrls) {
		CompletableFuture<URI> first = new CompletableFuture<>();
		AtomicInteger failures = new AtomicInteger();
		for (URI url : relayUrls) {
			Threads.start("iroh-relay-connect", () -> {
				try {
					relay(url);
					synchronized (Endpoint.this) {
						if (!first.isDone()) {
							if (!closed) {
								homeRelay = url;
								first.complete(url);
							}
							else {
								first.complete(null);
							}
						}
					}
				}
				catch (IOException e) {
					LOG.log(Level.INFO, "relay " + url + " unavailable", e);
					if (failures.incrementAndGet() == relayUrls.size()) {
						first.complete(null);
					}
				}
			});
		}
		if (!blockOnRelay) {
			return;
		}
		try {
			first.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
		catch (ExecutionException | TimeoutException ignored) {
			// The relay attempt keeps running in the background; isOnline() reports when it succeeds.
		}
	}

	/** The relay transport for the given relay, connecting to it when needed. */
	private RelayTransport relay(URI url) throws IOException {
		RelayTransport existing = relays.get(url);
		if (existing != null) {
			return existing;
		}
		synchronized (relays) {
			existing = relays.get(url);
			if (existing != null) {
				return existing;
			}
			if (closed) {
				throw new IOException("endpoint closed");
			}
			RelayTransport transport = RelayTransport.connect(url, secretKey, timeout, relayTrustManager);
			if (closed) {
				transport.close();
				throw new IOException("endpoint closed");
			}
			socket.addTransport(transport);
			relays.put(url, transport);
			return transport;
		}
	}

	public EndpointId id() {
		return secretKey.endpointId();
	}

	public InetSocketAddress localAddress() {
		return (InetSocketAddress) socket.getLocalSocketAddress();
	}

	public Optional<URI> homeRelay() {
		return Optional.ofNullable(homeRelay);
	}

	/**
	 * Whether the endpoint has an authenticated relay connection. iroh's {@code Endpoint::online} has the same
	 * meaning; the relay address is in the ticket only after the relay connection was established.
	 */
	public boolean isOnline() {
		if (closed) {
			return false;
		}
		URI relay = homeRelay;
		if (relay == null) {
			return false;
		}
		RelayTransport transport = relays.get(relay);
		return transport != null && transport.isConnected();
	}

	/**
	 * Waits until QAD or port mapping has produced at least one direct address, or until {@code maxWait} expires.
	 * Discovery is best-effort, so a false result only means no address was found in time; the relay still works.
	 */
	public boolean awaitDirectAddresses(Duration maxWait) throws IOException {
		long deadline = System.nanoTime() + maxWait.toNanos();
		try {
			while (true) {
				if (closed) {
					throw new IOException("endpoint closed");
				}
				DirectAddressDiscovery current = discovery;
				if (current != null && !current.addresses().isEmpty()) {
					return true;
				}
				if (System.nanoTime() - deadline >= 0) {
					return false;
				}
				Thread.sleep(25);
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException(e);
		}
	}

	/** Waits until the endpoint has an authenticated relay connection. */
	public void awaitOnline(Duration maxWait) throws IOException {
		long deadline = System.nanoTime() + maxWait.toNanos();
		try {
			while (!isOnline()) {
				if (closed) {
					throw new IOException("endpoint closed");
				}
				if (System.nanoTime() - deadline >= 0) {
					throw new IOException("endpoint is not online");
				}
				Thread.sleep(25);
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException(e);
		}
	}

	/**
	 * This endpoint's own address: its home relay, local UDP addresses, and the best-effort addresses found by QAD
	 * and port mapping. Discovery runs in the background, so callers that need it in a ticket can wait for
	 * {@link #awaitDirectAddresses}.
	 */
	public EndpointAddr addr() {
		Set<InetSocketAddress> direct = new LinkedHashSet<>();
		DirectAddressDiscovery current = discovery;
		if (current != null) {
			direct.addAll(current.addresses());
		}
		direct.addAll(localAddresses());
		URI relay = homeRelay;
		List<URI> relayList = relay == null ? Collections.emptyList() : Collections.singletonList(relay);
		return new EndpointAddr(id(), relayList, new ArrayList<>(direct));
	}

	private List<InetSocketAddress> localAddresses() {
		InetSocketAddress bound = localAddress();
		if (!bound.getAddress().isAnyLocalAddress()) {
			return Collections.singletonList(bound);
		}
		List<InetSocketAddress> addresses = new ArrayList<>();
		try {
			for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
				if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
					continue;
				}
				for (InetAddress address : Collections.list(nif.getInetAddresses())) {
					if (address instanceof Inet6Address) {
						Inet6Address v6 = (Inet6Address) address;
						if (v6.isLinkLocalAddress() || v6.getScopeId() != 0) {
							continue;
						}
					}
					addresses.add(new InetSocketAddress(address, bound.getPort()));
				}
			}
		}
		catch (SocketException e) {
			LOG.fine("cannot list network interfaces: " + e.getMessage());
		}
		return addresses;
	}

	SharedEndpoint sharedEndpoint() {
		return server.getSharedEndpoint();
	}

	/**
	 * An open connection to the given endpoint for the given ALPN, reusing an existing one; concurrent callers
	 * share a single dial. Connections are dropped from the cache when they terminate.
	 */
	public QuicClientConnection connection(EndpointAddr remote, String alpn) throws IOException {
		return cached(new ConnectionKey(remote.id(), alpn), () -> connect(remote, alpn));
	}

	private interface Dialer {
		QuicClientConnection dial() throws IOException;
	}

	private QuicClientConnection cached(ConnectionKey key, Dialer dialer) throws IOException {
		CompletableFuture<QuicClientConnection> fresh = new CompletableFuture<>();
		CompletableFuture<QuicClientConnection> existing = connections.putIfAbsent(key, fresh);
		if (existing != null) {
			try {
				return existing.join();
			}
			catch (java.util.concurrent.CompletionException e) {
				Throwable cause = e.getCause();
				if (cause instanceof IOException) {
					throw (IOException) cause;
				}
				throw new IOException(cause);
			}
		}
		try {
			QuicClientConnection connection = dialer.dial();
			connection.setConnectionListener(event -> connections.remove(key, fresh));
			fresh.complete(connection);
			return connection;
		}
		catch (IOException | RuntimeException e) {
			connections.remove(key, fresh);
			fresh.completeExceptionally(e);
			throw e;
		}
	}

	/**
	 * Connects to the given endpoint over the first of its paths to complete a handshake: each direct address is
	 * tried at once, its relays shortly after. The handshake fails unless the remote proves it holds the key of
	 * {@code remote.id()}.
	 */
	public QuicClientConnection connect(EndpointAddr remote, String alpn) throws IOException {
		if (closed) {
			throw new IOException("endpoint closed");
		}
		List<CompletableFuture<QuicClientConnection>> attempts = new ArrayList<>();
		CompletableFuture<QuicClientConnection> winner = new CompletableFuture<>();
		AtomicInteger remaining = new AtomicInteger(remote.directAddresses().size() + remote.relayUrls().size());
		if (remaining.get() == 0) {
			throw new IOException("no addresses for " + remote.id());
		}
		List<IOException> failures = Collections.synchronizedList(new ArrayList<>());
		List<AddressSupplier> candidates = new ArrayList<>();
		for (InetSocketAddress address : remote.directAddresses()) {
			AddressSupplier candidate = () -> address;
			candidates.add(candidate);
			attempts.add(attempt(remote.id(), candidate, alpn, Duration.ZERO, winner, remaining, failures));
		}
		for (URI relayUrl : remote.relayUrls()) {
			Duration delay = remote.directAddresses().isEmpty() ? Duration.ZERO : RELAY_DELAY;
			AddressSupplier candidate = () -> relay(relayUrl).addressFor(remote.id());
			candidates.add(candidate);
			attempts.add(attempt(remote.id(), candidate, alpn, delay, winner, remaining, failures));
		}
		try {
			QuicClientConnection connection = winner.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
			// Close the handshakes that lost the race.
			attempts.forEach(a -> a.thenAccept(c -> {
				if (c != connection) {
					c.close();
				}
			}));
			if (candidates.size() > 1) {
				Threads.start("iroh-extra-paths", () -> openExtraPaths(connection, candidates));
			}
			return connection;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException(e);
		}
		catch (ExecutionException e) {
			IOException failure = new IOException("could not connect to " + remote.id(), e.getCause());
			failures.forEach(failure::addSuppressed);
			throw failure;
		}
		catch (TimeoutException e) {
			attempts.forEach(a -> a.thenAccept(QuicConnection::close));
			throw new IOException("timed out connecting to " + remote.id());
		}
	}

	/**
	 * Opens a multipath path to each candidate address the connection does not already use, as iroh does: a direct
	 * path beside the relay, and the relay as a fallback beside a direct path.
	 */
	private void openExtraPaths(QuicClientConnection connection, List<AddressSupplier> candidates) {
		if (!(connection instanceof QuicConnectionImpl)) {
			return;
		}
		QuicConnectionImpl impl = (QuicConnectionImpl) connection;
		if (!impl.isMultipathEnabled()) {
			return;
		}
		InetSocketAddress used = connection.getServerAddress();
		long deadline = System.nanoTime() + EXTRA_PATH_WAIT.toNanos();
		for (AddressSupplier candidate : candidates) {
			try {
				InetSocketAddress address = candidate.get();
				if (address.equals(used)) {
					continue;
				}
				while (!impl.openPath(address).isPresent()) {
					if (System.nanoTime() > deadline || !connection.isConnected()) {
						LOG.fine("no path id available for " + address);
						return;
					}
					Thread.sleep(20);
				}
			}
			catch (IOException e) {
				LOG.log(Level.FINE, "extra path not opened", e);
			}
			catch (InterruptedException e) {
				return;
			}
		}
	}

	private interface AddressSupplier {
		InetSocketAddress get() throws IOException;
	}

	private CompletableFuture<QuicClientConnection> attempt(EndpointId remote, AddressSupplier address, String alpn, Duration delay,
															CompletableFuture<QuicClientConnection> winner, AtomicInteger remaining,
															List<IOException> failures) {
		CompletableFuture<QuicClientConnection> result = new CompletableFuture<>();
		Threads.start("iroh-connect", () -> {
			try {
				if (!delay.isZero()) {
					Thread.sleep(delay.toMillis());
				}
				if (winner.isDone()) {
					result.cancel(false);
					return;
				}
				QuicClientConnection connection = connectVia(remote, address.get(), alpn);
				result.complete(connection);
				if (!winner.complete(connection)) {
					connection.close();
				}
			}
			catch (IOException e) {
				failures.add(e);
				result.completeExceptionally(e);
				if (remaining.decrementAndGet() == 0) {
					winner.completeExceptionally(e);
				}
				return;
			}
			catch (InterruptedException e) {
				result.cancel(false);
				return;
			}
			remaining.decrementAndGet();
		});
		return result;
	}

	/**
	 * Connects to the given endpoint at a known address: a direct UDP address, or a mapped address of one of the
	 * endpoint's transports.
	 */
	public QuicClientConnection connect(EndpointId remote, InetSocketAddress address, String alpn) throws IOException {
		return connectVia(remote, address, alpn);
	}

	private QuicClientConnection connectVia(EndpointId remote, InetSocketAddress address, String alpn) throws IOException {
		QuicClientConnection connection = QuicClientConnection.newBuilder()
				// A literal, so no DNS lookup happens.
				.host(address.getAddress().getHostAddress())
				.port(address.getPort())
				.applicationProtocol(alpn)
				.serverRawPublicKey(remote::matches)
				.clientRawPublicKey(secretKey.keyPair())
				.maxIdleTimeout(MAX_IDLE_TIMEOUT)
				.connectTimeout(timeout)
				.defaultStreamReceiveBufferSize(streamReceiveWindow)
				.sharedEndpoint(server.getSharedEndpoint())
				.multipath(maxPathId)
				.natTraversal(0)
				.logger(kwikLogger())
				.build();
		connection.connect();
		return connection;
	}

	/**
	 * kwik's errors go to java.util.logging; with -Diroh.kwik.log=true, its warnings and errors go to stdout, with
	 * =info also its info messages, and with =packets also every packet.
	 */
	static tech.kwik.core.log.Logger kwikLogger() {
		String level = System.getProperty("iroh.kwik.log", "false");
		if (level.equals("false")) {
			return new KwikLog();
		}
		tech.kwik.core.log.SysOutLogger log = new tech.kwik.core.log.SysOutLogger();
		log.logWarning(true);
		log.logInfo(level.equals("info") || level.equals("packets"));
		log.logPackets(level.equals("packets"));
		return log;
	}

	@Override
	public void close() {
		closed = true;
		DirectAddressDiscovery current = discovery;
		if (current != null) {
			current.close();
		}
		connections.values().forEach(f -> f.thenAccept(QuicConnection::close));
		relays.values().forEach(RelayTransport::close);
		server.close();
		socket.close();
	}

	private final class Factory implements ApplicationProtocolConnectionFactory {
		private final ProtocolHandler handler;

		Factory(ProtocolHandler handler) {
			this.handler = handler;
		}

		@Override
		public ApplicationProtocolConnection createConnection(String protocol, QuicConnection connection) {
			EndpointId remote = EndpointId.fromPublicKey(connection.getPeerRawPublicKey());
			InetSocketAddress remoteAddress = ((ServerConnection) connection).getInitialRemoteAddress();
			return new ApplicationProtocolConnection() {
				@Override
				public void acceptPeerInitiatedStream(QuicStream stream) {
					handler.acceptStream(remote, remoteAddress, stream);
				}
			};
		}

		@Override
		public int maxConcurrentPeerInitiatedBidirectionalStreams() {
			return maxBidirectionalStreams;
		}

		@Override
		public int maxConcurrentPeerInitiatedUnidirectionalStreams() {
			return maxUnidirectionalStreams;
		}
	}
}
