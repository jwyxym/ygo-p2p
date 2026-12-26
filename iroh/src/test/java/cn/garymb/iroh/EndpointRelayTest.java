package cn.garymb.iroh;

import org.junit.Test;
import tech.kwik.core.QuicClientConnection;
import tech.kwik.core.QuicStream;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Exercises the complete QUIC + raw-public-key TLS path through the public YGOPro3 relay.
 */
public class EndpointRelayTest {

	private static final String ALPN = "ygopro3/p2p";
	private static final URI RELAY = URI.create("https://p2p.ygopro3.cn");

	private static final class Echo implements ProtocolHandler {
		final AtomicInteger streams = new AtomicInteger();

		@Override
		public void acceptStream(EndpointId remote, InetSocketAddress remoteAddress, QuicStream stream) {
			streams.incrementAndGet();
			Thread thread = new Thread(() -> {
				try (InputStream in = stream.getInputStream(); OutputStream out = stream.getOutputStream()) {
					byte[] buffer = new byte[8192];
					int read;
					while ((read = in.read(buffer)) >= 0) {
						out.write(buffer, 0, read);
					}
				}
				catch (IOException ignored) {
				}
			}, "echo-stream");
			thread.setDaemon(true);
			thread.start();
		}
	}

	@Test
	public void completesAQuicConnectionOverTheRelay() throws Exception {
		SecretKey keyA = SecretKey.generate();
		SecretKey keyB = SecretKey.generate();
		Echo echoA = new Echo();
		Echo echoB = new Echo();
		try (Endpoint a = Endpoint.builder(keyA)
				.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
				.relays(Collections.singletonList(RELAY))
				.protocol(ALPN, echoA)
				.build();
			 Endpoint b = Endpoint.builder(keyB)
					 .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
					 .relays(Collections.singletonList(RELAY))
					 .protocol(ALPN, echoB)
					 .build()) {
			assertTrue(a.isOnline());
			assertTrue(b.isOnline());
			System.out.println("home relays: " + a.homeRelay() + " / " + b.homeRelay());
			// Only the relay address: forces the QUIC datagrams through the relay.
			EndpointAddr viaRelay = new EndpointAddr(b.id(), b.addr().relayUrls(), Collections.emptyList());
			QuicClientConnection connection = a.connect(viaRelay, ALPN);
			assertEquals("hello over iroh relay",
					echo(connection, "hello over iroh relay"));
			assertEquals(1, echoB.streams.get());
			connection.close();
		}
	}

	private static String echo(QuicClientConnection connection, String message) throws IOException {
		QuicStream stream = connection.createStream(true);
		try (OutputStream out = stream.getOutputStream()) {
			out.write(message.getBytes(StandardCharsets.UTF_8));
		}
		return new String(stream.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
	}
}
