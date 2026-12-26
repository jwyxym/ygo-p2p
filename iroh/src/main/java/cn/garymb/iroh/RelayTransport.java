package cn.garymb.iroh;

import static cn.garymb.iroh.RelayProtocol.*;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import org.threeten.bp.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A client of an iroh relay (iroh-relay protocol v2, falling back to v1), carrying QUIC datagrams to and from
 * other endpoints connected to the same relay. Each remote endpoint is addressed by a relay mapped address.
 *
 * This Android port uses OkHttp's WebSocket client, because java.net.http is not available on Android. The relay
 * framing and reconnection behaviour follow {@link RelayProtocol}.
 */
public final class RelayTransport implements PacketTransport, AutoCloseable {

	private static final Logger LOG = Logger.getLogger(RelayTransport.class.getName());

	private static final Duration MIN_BACKOFF = Duration.ofMillis(250);
	private static final Duration MAX_BACKOFF = Duration.ofSeconds(30);
	private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread t = new Thread(r, "iroh-relay-timer");
		t.setDaemon(true);
		return t;
	});

	private final URI relayUrl;
	private final SecretKey secretKey;
	private final Duration timeout;
	private final X509TrustManager trustManager;
	private final Map<EndpointId, InetSocketAddress> addresses = new ConcurrentHashMap<>();
	private final Map<InetSocketAddress, EndpointId> endpoints = new ConcurrentHashMap<>();
	private final ScheduledFuture<?> pinger;
	private final AtomicInteger connectionCount = new AtomicInteger();
	private volatile Connection current;
	private volatile PacketSink sink;
	private volatile boolean closed;
	private Duration backoff = MIN_BACKOFF;

	private RelayTransport(URI relayUrl, SecretKey secretKey, Duration timeout, X509TrustManager trustManager) {
		this.relayUrl = relayUrl;
		this.secretKey = secretKey;
		this.timeout = timeout;
		this.trustManager = trustManager;
		this.pinger = TIMER.scheduleWithFixedDelay(this::ping, PING_INTERVAL.toMillis(), PING_INTERVAL.toMillis(), TimeUnit.MILLISECONDS);
	}

	/**
	 * Connects to the relay and authenticates as the endpoint of the given key. When the connection is lost
	 * later, the transport reconnects with backoff; mapped addresses stay valid across reconnects.
	 * @param relayUrl  the relay URL as iroh uses it, e.g. https://relay.example/ (http only for local testing)
	 */
	public static RelayTransport connect(URI relayUrl, SecretKey secretKey, Duration timeout) throws IOException {
		return connect(relayUrl, secretKey, timeout, null);
	}

	/**
	 * @param trustManager  trust manager for the relay's certificate, or null for the default trust store
	 */
	public static RelayTransport connect(URI relayUrl, SecretKey secretKey, Duration timeout, X509TrustManager trustManager) throws IOException {
		RelayTransport transport = new RelayTransport(relayUrl, secretKey, timeout, trustManager);
		try {
			transport.current = transport.openConnection();
		}
		catch (IOException e) {
			transport.close();
			throw e;
		}
		return transport;
	}

	public URI relayUrl() {
		return relayUrl;
	}

	/** The negotiated relay protocol version of the current connection, e.g. "iroh-relay-v2". */
	public String protocol() {
		Connection connection = current;
		return connection == null ? null : connection.protocol;
	}

	public boolean isConnected() {
		Connection connection = current;
		return connection != null && connection.isAuthenticated();
	}

	/** How many times a relay connection has been established (1 until the first reconnect). */
	public int connectionCount() {
		return connectionCount.get();
	}

	/** The mapped address under which the given endpoint is reachable via this relay. */
	public InetSocketAddress addressFor(EndpointId remote) {
		return addresses.computeIfAbsent(remote, id -> {
			InetSocketAddress mapped = MappedAddresses.newRelayMapped();
			endpoints.put(mapped, id);
			return mapped;
		});
	}

	private Connection openConnection() throws IOException {
		Connection connection = new Connection();
		URI wsUri = URI.create(("https".equals(relayUrl.getScheme()) ? "wss" : "ws") + "://" + relayUrl.getRawAuthority() + RELAY_PATH);
		Request request = new Request.Builder()
				.url(wsUri.toString())
				.addHeader("Sec-WebSocket-Protocol", V2 + ", " + V1)
				.build();
		client().newWebSocket(request, connection);
		try {
			connection.authenticated.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			connection.abort();
			throw new IOException(e);
		}
		catch (ExecutionException e) {
			connection.abort();
			throw new IOException("relay connection failed: " + e.getCause().getMessage(), e.getCause());
		}
		catch (TimeoutException e) {
			connection.abort();
			throw new IOException("relay connection timed out", e);
		}
		connectionCount.incrementAndGet();
		return connection;
	}

	private OkHttpClient client() throws IOException {
		OkHttpClient.Builder builder = new OkHttpClient.Builder()
				// iroh connects to relays directly; Android's global HTTP proxy may reject WebSocket upgrades.
				.proxy(Proxy.NO_PROXY)
				.connectTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
				.readTimeout(0, TimeUnit.MILLISECONDS)
				.writeTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS);
		if (trustManager != null) {
			try {
				SSLContext context = SSLContext.getInstance("TLS");
				context.init(null, new TrustManager[]{trustManager}, null);
				builder.sslSocketFactory(context.getSocketFactory(), trustManager);
			}
			catch (NoSuchAlgorithmException | KeyManagementException e) {
				throw new IOException(e);
			}
		}
		return builder.build();
	}

	private void connectionLost(Connection connection, Duration delay) {
		synchronized (this) {
			if (closed || connection != current || connection.lost) {
				return;
			}
			connection.lost = true;
		}
		connection.abort();
		LOG.fine("relay connection to " + relayUrl + " lost, reconnecting in " + delay.toMillis() + "ms");
		scheduleReconnect(delay);
	}

	/**
	 * Attempts block for up to the connect timeout, so they run on their own thread: the timer is shared by all
	 * transports, and one dialling an unresponsive host must not hold up the others.
	 */
	private void scheduleReconnect(Duration delay) {
		TIMER.schedule(() -> Threads.start("iroh-relay-reconnect", this::reconnect), delay.toMillis(), TimeUnit.MILLISECONDS);
	}

	private void reconnect() {
		if (closed) {
			return;
		}
		Connection connection;
		try {
			connection = openConnection();
		}
		catch (IOException e) {
			Duration delay;
			synchronized (this) {
				delay = backoff;
				backoff = backoff.multipliedBy(2).compareTo(MAX_BACKOFF) > 0 ? MAX_BACKOFF : backoff.multipliedBy(2);
			}
			LOG.fine("relay reconnect to " + relayUrl + " failed (" + e.getMessage() + "), retrying in " + delay.toMillis() + "ms");
			scheduleReconnect(delay);
			return;
		}
		synchronized (this) {
			if (closed) {
				connection.abort();
				return;
			}
			current = connection;
			backoff = MIN_BACKOFF;
		}
		LOG.info("reconnected to relay " + relayUrl);
	}

	/** Pings the relay; a connection that did not answer the previous ping is considered dead. */
	private void ping() {
		Connection connection = current;
		if (closed || connection == null || !connection.isAuthenticated()) {
			return;
		}
		if (connection.outstandingPing != null) {
			connectionLost(connection, Duration.ZERO);
			return;
		}
		byte[] payload = new byte[8];
		ThreadLocalRandom.current().nextBytes(payload);
		connection.outstandingPing = payload;
		byte[] ping = new byte[9];
		ping[0] = (byte) PING;
		System.arraycopy(payload, 0, ping, 1, payload.length);
		connection.sendFrame(ping);
	}

	@Override
	public boolean handles(InetSocketAddress destination) {
		return endpoints.containsKey(destination);
	}

	@Override
	public void send(InetSocketAddress destination, byte[] data, int offset, int length) throws IOException {
		EndpointId to = endpoints.get(destination);
		if (to == null) {
			throw new IOException("unknown relay mapped address " + destination);
		}
		if (closed) {
			// The endpoint closed this transport. Dropping the datagram is like a UDP path going down; QUIC
			// retransmits if the connection is still alive.
			return;
		}
		Connection connection = current;
		if (connection == null || !connection.isAuthenticated()) {
			// Like a UDP path that is down: the datagram is lost and QUIC retransmits.
			return;
		}
		byte[] frame = new byte[1 + 32 + 1 + length];
		frame[0] = (byte) CLIENT_TO_RELAY_DATAGRAM;
		System.arraycopy(to.toBytes(), 0, frame, 1, 32);
		frame[33] = 0; // ECN
		System.arraycopy(data, offset, frame, 34, length);
		connection.sendFrame(frame);
	}

	@Override
	public void start(PacketSink sink) {
		this.sink = sink;
	}

	@Override
	public void close() {
		synchronized (this) {
			closed = true;
		}
		pinger.cancel(false);
		Connection connection = current;
		if (connection != null) {
			connection.close();
		}
	}

	/** One WebSocket session with the relay. */
	private final class Connection extends WebSocketListener {
		private final CompletableFuture<Void> authenticated = new CompletableFuture<>();
		private volatile WebSocket webSocket;
		private volatile String protocol;
		private volatile byte[] outstandingPing;
		private volatile boolean lost;

		boolean isAuthenticated() {
			return authenticated.isDone() && !authenticated.isCompletedExceptionally() && !lost;
		}

		void sendFrame(byte[] frame) {
			WebSocket ws = webSocket;
			if (ws != null) {
				ws.send(ByteString.of(frame));
			}
		}

		void close() {
			WebSocket ws = webSocket;
			if (ws != null) {
				ws.close(1000, "bye");
				ws.cancel();
			}
			authenticated.completeExceptionally(new IOException("closed"));
		}

		void abort() {
			WebSocket ws = webSocket;
			if (ws != null) {
				ws.cancel();
			}
			authenticated.completeExceptionally(new IOException("aborted"));
		}

		private void handleFrame(byte[] bytes) {
			ByteBuffer frame = ByteBuffer.wrap(bytes);
			int type = (int) readVarint(frame);
			if (!authenticated.isDone()) {
				handleHandshakeFrame(type, frame);
				return;
			}
			switch (type) {
				case RELAY_TO_CLIENT_DATAGRAM:
				case RELAY_TO_CLIENT_DATAGRAM_BATCH: {
					EndpointId from = readEndpointId(frame);
					frame.get(); // ECN
					int segmentSize = type == RELAY_TO_CLIENT_DATAGRAM_BATCH ? frame.getShort() & 0xffff : 0;
					PacketSink packetSink = RelayTransport.this.sink;
					if (packetSink == null) {
						return;
					}
					InetSocketAddress source = addressFor(from);
					byte[] contents = new byte[frame.remaining()];
					frame.get(contents);
					if (segmentSize == 0) {
						packetSink.deliver(source, contents, 0, contents.length);
					}
					else {
						for (int offset = 0; offset < contents.length; offset += segmentSize) {
							packetSink.deliver(source, contents, offset, Math.min(segmentSize, contents.length - offset));
						}
					}
					break;
				}
				case PING: {
					byte[] payload = new byte[8];
					frame.get(payload);
					byte[] pong = new byte[9];
					pong[0] = (byte) PONG;
					System.arraycopy(payload, 0, pong, 1, payload.length);
					sendFrame(pong);
					break;
				}
				case PONG: {
					byte[] payload = new byte[8];
					frame.get(payload);
					if (Arrays.equals(payload, outstandingPing)) {
						outstandingPing = null;
					}
					break;
				}
				case ENDPOINT_GONE:
					LOG.fine("relay: endpoint gone " + readEndpointId(frame));
					break;
				case STATUS:
					LOG.info("relay status " + (frame.get() & 0xff) + " from " + relayUrl);
					break;
				case HEALTH:
					LOG.info("relay health: " + StandardCharsets.UTF_8.decode(frame));
					break;
				case RESTARTING: {
					// RelayToClientMsg::Restarting { reconnect_in: u32 millis, try_for: u32 millis }
					long reconnectIn = frame.getInt() & 0xffffffffL;
					LOG.info("relay " + relayUrl + " restarting, reconnecting in " + reconnectIn + "ms");
					connectionLost(this, Duration.ofMillis(Math.min(reconnectIn, MAX_BACKOFF.toMillis())));
					break;
				}
				default:
					LOG.fine("relay: ignoring frame type " + type);
					break;
			}
		}

		private void handleHandshakeFrame(int type, ByteBuffer frame) {
			switch (type) {
				case SERVER_CHALLENGE: {
					// postcard ServerChallenge { challenge: [u8; 16] }: the 16 bytes as they are
					byte[] challenge = new byte[16];
					frame.get(challenge);
					byte[] signature = sign(secretKey, challengeMessage(challenge));
					// postcard ClientAuth { public_key: [u8; 32], signature: serde_bytes [u8; 64] }
					byte[] auth = new byte[1 + 32 + 1 + 64];
					auth[0] = (byte) CLIENT_AUTH;
					System.arraycopy(secretKey.endpointId().toBytes(), 0, auth, 1, 32);
					auth[33] = 64;
					System.arraycopy(signature, 0, auth, 34, 64);
					sendFrame(auth);
					break;
				}
				case SERVER_CONFIRMS_AUTH:
					authenticated.complete(null);
					break;
				case SERVER_DENIES_AUTH: {
					int length = (int) readPostcardVarint(frame);
					byte[] reason = new byte[Math.min(length, frame.remaining())];
					frame.get(reason);
					authenticated.completeExceptionally(new IOException("relay denied authentication: " + new String(reason, StandardCharsets.UTF_8)));
					break;
				}
				default:
					authenticated.completeExceptionally(new IOException("unexpected handshake frame " + type));
					break;
			}
		}

		@Override
		public void onOpen(WebSocket webSocket, Response response) {
			this.webSocket = webSocket;
			this.protocol = response.header("Sec-WebSocket-Protocol");
		}

		@Override
		public void onMessage(WebSocket webSocket, String text) {
			// The relay protocol is binary only.
		}

		@Override
		public void onMessage(WebSocket webSocket, ByteString bytes) {
			try {
				byte[] frame = bytes.toByteArray();
				if (frame.length > MAX_FRAME_SIZE) {
					throw new IllegalStateException("relay frame too large");
				}
				handleFrame(frame);
			}
			catch (RuntimeException e) {
				LOG.log(Level.WARNING, "invalid relay frame from " + relayUrl, e);
			}
		}

		@Override
		public void onClosing(WebSocket webSocket, int code, String reason) {
			webSocket.close(code, reason);
		}

		@Override
		public void onClosed(WebSocket webSocket, int code, String reason) {
			authenticated.completeExceptionally(new IOException("relay closed connection: " + code + " " + reason));
			connectionLost(this, MIN_BACKOFF);
		}

		@Override
		public void onFailure(WebSocket webSocket, Throwable error, Response response) {
			authenticated.completeExceptionally(error);
			connectionLost(this, MIN_BACKOFF);
		}
	}
}
