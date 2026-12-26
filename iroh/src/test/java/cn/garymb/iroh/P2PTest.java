package cn.garymb.iroh;

import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;

public class P2PTest {

	private static final URI RELAY = URI.create("https://p2p.ygopro3.cn");

	private static final class EchoServer implements AutoCloseable {
		private final ServerSocket listener;
		private final AtomicBoolean closed = new AtomicBoolean();
		private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
		private final Thread thread;

		EchoServer() throws IOException {
			listener = new ServerSocket();
			listener.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
			thread = new Thread(this::acceptLoop, "test-echo-accept");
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
				Thread echo = new Thread(() -> echo(socket), "test-echo");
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

	@Test
	public void tunnelsTcpThroughTheRelayWithRepeatedConnections() throws Exception {
		try (EchoServer echo = new EchoServer()) {
			SecretKey hostKey = SecretKey.generate();
			try (Ygopro3P2P.Host host = Ygopro3P2P.host(hostKey, Collections.singletonList(RELAY), echo.port())) {
				// The complete ticket first: it contains the host's direct addresses as well as its relay.
				try (Ygopro3P2P.Join join = Ygopro3P2P.join(host.roomCode())) {
					exchange(join, "hello over the complete ticket");
				}

				// Force the relay path: keep only the relay address from the ticket.
				EndpointAddr relayOnlyAddr = new EndpointAddr(host.endpoint().id(), host.ticket().address().relayUrls(), Collections.emptyList());
				Ticket relayOnly = new Ticket(relayOnlyAddr, host.ticket().token());
				try (Ygopro3P2P.Join join = Ygopro3P2P.join(relayOnly.encode())) {
					System.out.println("joining via host local address: " + join.localAddressString());
					exchange(join, "first relay tunnel");
					exchange(join, "second relay tunnel");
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
}
