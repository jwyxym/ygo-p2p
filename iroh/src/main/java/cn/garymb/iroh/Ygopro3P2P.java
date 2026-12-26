package cn.garymb.iroh;

import tech.kwik.core.QuicClientConnection;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.QuicStream;
import tech.kwik.core.stream.QuicStreamImpl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import org.threeten.bp.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * YGOPro3's application protocol on top of iroh 1.4.1. The host creates a {@code p2p://} ticket carrying its iroh
 * {@link EndpointAddr} and a 16-byte room token; every joiner opens a QUIC connection, presents the token on the
 * first bidirectional stream, reads the accept byte {@code 1}, and then the stream is a raw TCP tunnel to the host's
 * local duel server (port 7911 in YGOPro3).
 *
 * The QUIC/TLS parameters, ALPN, stream limits, timeouts and wire formats match the Rust implementation in
 * {@code ygopro3_p2p}; in particular, unlike iroh's default preset, this protocol only allows one bidirectional stream
 * and no unidirectional streams per connection.
 */
public final class Ygopro3P2P {

	public static final String ALPN = "ygopro3/p2p";
	public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(30);
	public static final Duration RELAY_TIMEOUT = Duration.ofSeconds(5);
	public static final Duration JOIN_TIMEOUT = Duration.ofSeconds(8);
	public static final Duration HANDSHAKE_TIMEOUT = Duration.ofSeconds(10);
	public static final int MAX_CONNECTIONS = 32;

	private static final Logger LOG = Logger.getLogger(Ygopro3P2P.class.getName());
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread thread = new Thread(r, "ygopro3-p2p-timer");
		thread.setDaemon(true);
		return thread;
	});
	private static final InetAddress LOOPBACK = loopback();

	private Ygopro3P2P() {
	}

	/**
	 * Creates a room. The endpoint waits for the relay to come online for up to {@code relayTimeout} seconds, as
	 * YGOPro3's host does, and returns as soon as the ticket is ready. The host does not listen on a local port: it
	 * dials {@code localPort} on 127.0.0.1 for every accepted joiner.
	 */
	public static Host host(SecretKey secretKey, List<URI> relayUrls, int localPort) throws IOException {
		return host(secretKey, relayUrls, localPort, RELAY_TIMEOUT);
	}

	public static Host host(SecretKey secretKey, List<URI> relayUrls, int localPort, Duration relayTimeout) throws IOException {
		if (secretKey == null) {
			throw new IOException("secret key is required");
		}
		if (localPort < 1 || localPort > 65535) {
			throw new IOException("Local duel server port must be between 1 and 65535");
		}
		if (relayTimeout == null || relayTimeout.isNegative() || relayTimeout.isZero()) {
			throw new IOException("relay timeout must be positive");
		}
		List<URI> relays = relayUrls == null ? Collections.emptyList() : relayUrls;
		byte[] token = newToken();
		HostHandler handler = new HostHandler(localPort, token, MAX_CONNECTIONS);
		Endpoint endpoint = null;
		try {
			Endpoint.Builder builder = Endpoint.builder(secretKey)
					.protocol(ALPN, handler)
					.maxBidirectionalStreams(1)
					.maxUnidirectionalStreams(0)
					.timeout(CONNECT_TIMEOUT)
					.blockOnRelay(false);
			if (!relays.isEmpty()) {
				builder.relays(relays);
			}
			endpoint = builder.build();
			if (!relays.isEmpty()) {
				try {
					endpoint.awaitOnline(relayTimeout);
				}
				catch (IOException e) {
					throw new IOException("P2P relay connection timed out (" + relayTimeout.getSeconds() + " seconds)", e);
				}
			}
			Ticket ticket = new Ticket(endpoint.addr(), token);
			return new Host(endpoint, handler, ticket, ticket.encode());
		}
		catch (IOException e) {
			if (endpoint != null) {
				endpoint.close();
			}
			else {
				handler.close();
			}
			throw e;
		}
		catch (RuntimeException e) {
			if (endpoint != null) {
				endpoint.close();
			}
			else {
				handler.close();
			}
			throw new IOException("Could not create P2P room: " + e.getMessage(), e);
		}
	}

	/**
	 * Joins a room and waits until the first tunnel has been established, exactly as YGOPro3's {@code join} does.
	 * The returned session has a local TCP listener (127.0.0.1, ephemeral port) to which the game connects. The
	 * first local connection uses the pre-established tunnel; every following local connection opens a new QUIC
	 * connection and repeats the token handshake.
	 */
	public static Join join(String roomCode) throws IOException {
		return join(roomCode, JOIN_TIMEOUT);
	}

	public static Join join(String roomCode, Duration timeout) throws IOException {
		if (timeout == null || timeout.isNegative() || timeout.isZero()) {
			throw new IOException("join timeout must be positive");
		}
		Ticket ticket;
		try {
			ticket = Ticket.decode(roomCode);
		}
		catch (IllegalArgumentException e) {
			throw new IOException(e.getMessage(), e);
		}
		ServerSocket listener = null;
		Endpoint endpoint = null;
		Tunnel first = null;
		try {
			listener = new ServerSocket();
			listener.bind(new InetSocketAddress(LOOPBACK, 0));
			endpoint = Endpoint.builder(SecretKey.generate())
					.timeout(timeout)
					.maxBidirectionalStreams(1)
					.maxUnidirectionalStreams(0)
					.build();
			first = connectTunnel(endpoint, ticket, timeout);
			return new Join(endpoint, ticket, listener, first, timeout);
		}
		catch (IOException e) {
			if (first != null) {
				first.close();
			}
			if (listener != null) {
				closeQuietly(listener);
			}
			if (endpoint != null) {
				endpoint.close();
			}
			throw e;
		}
		catch (RuntimeException e) {
			if (first != null) {
				first.close();
			}
			if (listener != null) {
				closeQuietly(listener);
			}
			if (endpoint != null) {
				endpoint.close();
			}
			throw new IOException("Could not join P2P room: " + e.getMessage(), e);
		}
	}

	/** Opens one QUIC connection and completes YGOPro3's token handshake. */
	private static Tunnel connectTunnel(Endpoint endpoint, Ticket ticket, Duration timeout) throws IOException {
		long deadline = System.nanoTime() + timeout.toNanos();
		QuicClientConnection connection = endpoint.connect(ticket.address(), ALPN);
		long remaining = deadline - System.nanoTime();
		if (remaining <= 0) {
			connection.close();
			throw new IOException("P2P connection and room handshake timed out");
		}
		AtomicBoolean handshaking = new AtomicBoolean(true);
		ScheduledFuture<?> timer = TIMER.schedule(() -> {
			if (handshaking.compareAndSet(true, false)) {
				connection.close(0, "P2P handshake timeout");
			}
		}, remaining, TimeUnit.NANOSECONDS);
		try {
			QuicStream stream = connection.createStream(true);
			OutputStream out = stream.getOutputStream();
			out.write(ticket.token());
			out.flush();
			int accepted = stream.getInputStream().read();
			if (accepted != 1) {
				throw new IOException("P2P room rejected the connection");
			}
			if (!handshaking.compareAndSet(true, false)) {
				throw new IOException("P2P connection and room handshake timed out");
			}
			timer.cancel(false);
			return new Tunnel(connection, stream, null);
		}
		catch (IOException | RuntimeException e) {
			handshaking.set(false);
			timer.cancel(false);
			connection.close();
			throw e;
		}
	}

	private static byte[] newToken() {
		byte[] token = new byte[Ticket.TOKEN_LENGTH];
		RANDOM.nextBytes(token);
		// YGOPro3 uses Uuid::new_v4().into_bytes().
		token[6] = (byte) ((token[6] & 0x0f) | 0x40);
		token[8] = (byte) ((token[8] & 0x3f) | 0x80);
		return token;
	}

	private static void readFully(InputStream in, byte[] destination) throws IOException {
		int offset = 0;
		while (offset < destination.length) {
			int read = in.read(destination, offset, destination.length - offset);
			if (read < 0) {
				throw new IOException("P2P connection ended during the handshake");
			}
			offset += read;
		}
	}

	private static void closeQuietly(AutoCloseable closeable) {
		if (closeable == null) {
			return;
		}
		try {
			closeable.close();
		}
		catch (Exception e) {
			LOG.log(Level.FINE, "error closing P2P resource", e);
		}
	}

	private static InetAddress loopback() {
		try {
			return InetAddress.getByName("127.0.0.1");
		}
		catch (UnknownHostException e) {
			throw new AssertionError("127.0.0.1 must resolve", e);
		}
	}

	/** A hosted room. Close it to drop the endpoint, all relay connections and all tunnels. */
	public static final class Host implements AutoCloseable {
		private final Endpoint endpoint;
		private final HostHandler handler;
		private final Ticket ticket;
		private final String roomCode;
		private final AtomicBoolean closed = new AtomicBoolean();

		private Host(Endpoint endpoint, HostHandler handler, Ticket ticket, String roomCode) {
			this.endpoint = endpoint;
			this.handler = handler;
			this.ticket = ticket;
			this.roomCode = roomCode;
		}

		public String roomCode() {
			return roomCode;
		}

		public Ticket ticket() {
			return ticket;
		}

		public Endpoint endpoint() {
			return endpoint;
		}

		@Override
		public void close() {
			if (!closed.compareAndSet(false, true)) {
				return;
			}
			handler.close();
			endpoint.close();
		}
	}

	/**
	 * A joined room. Connect to {@link #localAddress()} as if it were the host's local duel server. Close it to
	 * stop accepting local connections and to drop the P2P session.
	 */
	public static final class Join implements AutoCloseable {
		private final Endpoint endpoint;
		private final Ticket ticket;
		private final ServerSocket listener;
		private final InetSocketAddress localAddress;
		private final Duration timeout;
		private final AtomicBoolean closed = new AtomicBoolean();
		private final Object lock = new Object();
		private final Thread acceptThread;
		private Tunnel pendingTunnel;
		private Tunnel activeTunnel;

		private Join(Endpoint endpoint, Ticket ticket, ServerSocket listener, Tunnel first, Duration timeout) {
			this.endpoint = endpoint;
			this.ticket = ticket;
			this.listener = listener;
			this.localAddress = (InetSocketAddress) listener.getLocalSocketAddress();
			this.timeout = timeout;
			this.pendingTunnel = first;
			this.acceptThread = Threads.start("ygopro3-join-accept", this::acceptLoop);
		}

		public Endpoint endpoint() {
			return endpoint;
		}

		public Ticket ticket() {
			return ticket;
		}

		public InetSocketAddress localAddress() {
			return localAddress;
		}

		/** The local TCP address in YGOPro3's form, e.g. {@code 127.0.0.1:51234}. */
		public String localAddressString() {
			return localAddress.getAddress().getHostAddress() + ":" + localAddress.getPort();
		}

		private void acceptLoop() {
			while (!closed.get()) {
				Socket socket;
				try {
					socket = listener.accept();
				}
				catch (IOException e) {
					if (!closed.get()) {
						LOG.log(Level.FINE, "P2P local listener stopped", e);
					}
					break;
				}
				if (closed.get()) {
					closeQuietly(socket);
					break;
				}
				Tunnel tunnel = takePending();
				if (tunnel == null) {
					try {
						tunnel = connectTunnel(endpoint, ticket, timeout);
					}
					catch (IOException e) {
						LOG.log(Level.FINE, "P2P tunnel to the room failed", e);
						closeQuietly(socket);
						continue;
					}
					synchronized (lock) {
						if (closed.get()) {
							tunnel.close();
							closeQuietly(socket);
							break;
						}
						activeTunnel = tunnel;
					}
				}
				try {
					tunnel.forward(socket);
				}
				catch (IOException e) {
					LOG.log(Level.FINE, "P2P tunnel ended with an error", e);
				}
				synchronized (lock) {
					if (activeTunnel == tunnel) {
						activeTunnel = null;
					}
				}
				closeQuietly(socket);
			}
			Tunnel pending = takePending();
			if (pending != null) {
				pending.close();
			}
		}

		private Tunnel takePending() {
			synchronized (lock) {
				Tunnel pending = pendingTunnel;
				if (pending != null) {
					pendingTunnel = null;
					activeTunnel = pending;
				}
				return pending;
			}
		}

		@Override
		public void close() {
			if (!closed.compareAndSet(false, true)) {
				return;
			}
			closeQuietly(listener);
			endpoint.close();
			Tunnel pending;
			Tunnel active;
			synchronized (lock) {
				pending = pendingTunnel;
				pendingTunnel = null;
				active = activeTunnel;
				activeTunnel = null;
			}
			if (pending != null) {
				pending.close();
			}
			if (active != null) {
				active.close();
			}
			if (Thread.currentThread() != acceptThread) {
				try {
					acceptThread.join(5000);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}
		}
	}

	private static final class HostHandler implements ProtocolHandler {
		private final int localPort;
		private final byte[] token;
		private final Semaphore permits;
		private final Set<Tunnel> active = ConcurrentHashMap.newKeySet();
		private volatile boolean closed;

		HostHandler(int localPort, byte[] token, int maxConnections) {
			this.localPort = localPort;
			this.token = token.clone();
			this.permits = new Semaphore(maxConnections);
		}

		@Override
		public void acceptStream(EndpointId remote, InetSocketAddress remoteAddress, QuicStream stream) {
			if (closed || !permits.tryAcquire()) {
				abort(stream, connectionOf(stream), "P2P connection limit reached");
				return;
			}
			Threads.start("ygopro3-host-connection", () -> serve(stream));
		}

		private void serve(QuicStream stream) {
			QuicConnection connection = connectionOf(stream);
			AtomicBoolean handshaking = new AtomicBoolean(true);
			ScheduledFuture<?> timeout = TIMER.schedule(() -> {
				if (handshaking.compareAndSet(true, false)) {
					abort(stream, connection, "P2P handshake timed out");
				}
			}, HANDSHAKE_TIMEOUT.toNanos(), TimeUnit.NANOSECONDS);
			Socket socket = null;
			boolean forwarded = false;
			try {
				byte[] supplied = new byte[Ticket.TOKEN_LENGTH];
				readFully(stream.getInputStream(), supplied);
				if (closed || !MessageDigest.isEqual(token, supplied)) {
					throw new IOException(closed ? "host closed" : "Invalid P2P room credential");
				}
				socket = new Socket();
				socket.connect(new InetSocketAddress(LOOPBACK, localPort), (int) HANDSHAKE_TIMEOUT.toMillis());
				if (closed || !handshaking.compareAndSet(true, false)) {
					throw new IOException(closed ? "host closed" : "P2P handshake timed out");
				}
				timeout.cancel(false);
				OutputStream out = stream.getOutputStream();
				out.write(1);
				out.flush();

				Tunnel[] holder = new Tunnel[1];
				holder[0] = new Tunnel(connection, stream, () -> {
					active.remove(holder[0]);
					permits.release();
				});
				active.add(holder[0]);
				forwarded = true;
				holder[0].forward(socket);
			}
			catch (IOException | RuntimeException e) {
				LOG.log(Level.FINE, "P2P host connection failed", e);
				if (!forwarded) {
					abort(stream, connection, "P2P tunnel closed");
				}
			}
			finally {
				handshaking.compareAndSet(true, false);
				timeout.cancel(false);
				if (!forwarded) {
					closeQuietly(socket);
					permits.release();
				}
			}
		}

		public void close() {
			closed = true;
			for (Tunnel tunnel : active) {
				tunnel.close();
			}
		}
	}

	private static QuicConnection connectionOf(QuicStream stream) {
		if (stream instanceof QuicStreamImpl) {
			return ((QuicStreamImpl) stream).getConnectionImpl();
		}
		return null;
	}

	private static void abort(QuicStream stream, QuicConnection connection, String reason) {
		if (connection != null) {
			try {
				connection.close(0, reason);
			}
			catch (RuntimeException e) {
				LOG.log(Level.FINE, "error closing P2P connection", e);
			}
		}
		else {
			try {
				stream.abortReading(0);
				stream.resetStream(0);
			}
			catch (RuntimeException e) {
				LOG.log(Level.FINE, "error aborting P2P stream", e);
			}
		}
	}
}
