package cn.garymb.iroh;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import org.threeten.bp.Duration;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertArrayEquals;

/**
 * Exercises the library on a real Android runtime: BouncyCastle Ed25519, the ticket codec, and a complete
 * YGOPro3 P2P session through the public relay.
 */
@RunWith(AndroidJUnit4.class)
public class AndroidSmokeTest {

	private static final URI RELAY = URI.create("https://p2p.ygopro3.cn");

	@Test
	public void ed25519WorksOnThisAndroidApi() throws Exception {
		SecretKey key = SecretKey.fromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
		assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", key.endpointId().toHex());
		byte[] message = "android-ed25519".getBytes(StandardCharsets.UTF_8);
		Signature signer = IrohCrypto.signature();
		signer.initSign(key.keyPair().getPrivate());
		signer.update(message);
		byte[] signature = signer.sign();
		Signature verifier = IrohCrypto.signature();
		verifier.initVerify(key.endpointId().toPublicKey());
		verifier.update(message);
		assertEquals(true, verifier.verify(signature));
	}

	@Test
	public void ticketRoundTripsOnThisAndroidApi() throws Exception {
		EndpointAddr address = new EndpointAddr(
				EndpointId.fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
				Collections.singletonList(RELAY),
				Collections.singletonList(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 33445)));
		byte[] token = new byte[16];
		for (int i = 0; i < token.length; i++) {
			token[i] = (byte) i;
		}
		Ticket ticket = new Ticket(address, token);
		String code = ticket.encode();
		Ticket decoded = Ticket.decode(code);
		assertEquals(address.id(), decoded.address().id());
		assertEquals(Collections.singletonList(URI.create("https://p2p.ygopro3.cn/")), decoded.address().relayUrls());
		assertEquals(address.directAddresses(), decoded.address().directAddresses());
		assertArrayEquals(token, decoded.token());
	}

	@Test
	public void tunnelsTcpOverThePublicRelayOnAndroid() throws Exception {
		try (EchoServer echo = new EchoServer()) {
			try (Ygopro3P2P.Host host = Ygopro3P2P.host(SecretKey.generate(), Collections.singletonList(RELAY), echo.port(), Duration.ofSeconds(20))) {
				Ticket ticket = host.ticket();
				Ticket relayOnly = new Ticket(new EndpointAddr(ticket.address().id(), ticket.address().relayUrls(), Collections.emptyList()), ticket.token());
				try (Ygopro3P2P.Join join = Ygopro3P2P.join(relayOnly.encode(), Duration.ofSeconds(20))) {
					System.out.println("Android joined via relay at " + join.localAddressString());
					exchange(join, "ANDROID-HOST-TO-JOIN");
					exchange(join, "ANDROID-SECOND-TUNNEL");
				}
			}
		}
	}

	private static void exchange(Ygopro3P2P.Join join, String message) throws IOException {
		try (Socket socket = new Socket()) {
			socket.connect(join.localAddress(), 5000);
			socket.setSoTimeout(15000);
			byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
			socket.getOutputStream().write(bytes);
			socket.getOutputStream().flush();
			byte[] echoed = new byte[bytes.length];
			int offset = 0;
			while (offset < echoed.length) {
				int read = socket.getInputStream().read(echoed, offset, echoed.length - offset);
				if (read < 0) {
					throw new IOException("echo connection ended early");
				}
				offset += read;
			}
			assertEquals(message, new String(echoed, StandardCharsets.UTF_8));
		}
	}

	private static final class EchoServer implements AutoCloseable {
		private final ServerSocket listener;
		private final AtomicBoolean closed = new AtomicBoolean();
		private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();

		EchoServer() throws IOException {
			listener = new ServerSocket();
			listener.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
			Thread thread = new Thread(this::acceptLoop, "android-test-echo-accept");
			thread.setDaemon(true);
			thread.start();
		}

		int port() {
			return listener.getLocalPort();
		}

		private void acceptLoop() {
			while (!closed.get()) {
				Socket socket;
				try {
					socket = listener.accept();
				}
				catch (IOException e) {
					return;
				}
				sockets.add(socket);
				Thread echo = new Thread(() -> echo(socket), "android-test-echo");
				echo.setDaemon(true);
				echo.start();
			}
		}

		private void echo(Socket socket) {
			try (Socket ignored = socket; InputStream in = socket.getInputStream(); OutputStream out = socket.getOutputStream()) {
				byte[] buffer = new byte[4096];
				int read;
				while ((read = in.read(buffer)) >= 0) {
					out.write(buffer, 0, read);
					out.flush();
				}
			}
			catch (IOException ignored) {
			}
			finally {
				sockets.remove(socket);
			}
		}

		@Override
		public void close() throws IOException {
			if (!closed.compareAndSet(false, true)) {
				return;
			}
			listener.close();
			for (Socket socket : sockets) {
				try {
					socket.close();
				}
				catch (IOException ignored) {
				}
			}
		}
	}
}
