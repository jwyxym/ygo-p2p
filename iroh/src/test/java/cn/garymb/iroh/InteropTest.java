package cn.garymb.iroh;

import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Runs the Rust probe (iroh 1.4.1, noq 1.4.0, YGOPro3's exact Cargo.lock) against this Java stack in both
 * directions, with the relay-only form of the ticket so that the datagrams really cross the relay.
 */
public class InteropTest {

	private static final URI RELAY = URI.create("https://p2p.ygopro3.cn");
	private Path probe;

	@Before
	public void findRustProbe() {
		String configured = System.getProperty("iroh.rust.probe");
		if (configured != null) {
			probe = Path.of(configured);
		}
		else {
			Path current = Path.of("").toAbsolutePath();
			Path root = Files.isDirectory(current.resolve("interop")) ? current : current.resolve("..");
			boolean windows = System.getProperty("os.name", "").toLowerCase().contains("win");
			probe = root.resolve("interop/ygopro3-probe/target/debug").resolve(windows ? "ygopro3-probe.exe" : "ygopro3-probe").normalize();
		}
		Assume.assumeTrue("Rust probe is not built: " + probe.toAbsolutePath(), Files.isRegularFile(probe));
	}

	@Test
	public void javaJoinsARustHostThroughTheRelay() throws Exception {
		int port;
		try (ServerSocket free = new ServerSocket()) {
			free.bind(new InetSocketAddress("127.0.0.1", 0));
			port = free.getLocalPort();
		}
		Process process = new ProcessBuilder(probe.toString(), "host", Integer.toString(port))
				.redirectErrorStream(true)
				.start();
		StringBuilder output = new StringBuilder();
		try {
			CompletableFuture<String> roomCode = new CompletableFuture<>();
			Thread reader = new Thread(() -> {
				try (BufferedReader lines = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
					String line;
					while ((line = lines.readLine()) != null) {
						output.append(line).append('\n');
						if (line.startsWith("ROOM_CODE=") && !roomCode.isDone()) {
							roomCode.complete(line.substring("ROOM_CODE=".length()).trim());
						}
					}
				}
				catch (IOException e) {
					roomCode.completeExceptionally(e);
				}
			}, "rust-host-output");
			reader.setDaemon(true);
			reader.start();
			String code;
			try {
				code = roomCode.get(30, TimeUnit.SECONDS);
			}
			catch (ExecutionException | TimeoutException e) {
				throw new AssertionError("Rust host did not print a room code. Output:\n" + output, e);
			}
			Ticket ticket = Ticket.decode(code);
			Ticket relayOnly = new Ticket(new EndpointAddr(ticket.address().id(), ticket.address().relayUrls(), Collections.emptyList()), ticket.token());
			try (Ygopro3P2P.Join join = Ygopro3P2P.join(relayOnly.encode(), Ygopro3P2P.JOIN_TIMEOUT)) {
				exchange(join, "JAVA-JOIN-RUST-HOST");
				// A second local connection must open a fresh QUIC connection to the Rust host.
				exchange(join, "JAVA-JOIN-RUST-HOST-2");
				System.out.println("Java joined Rust host via relay; local address " + join.localAddressString());
			}
		}
		finally {
			process.destroyForcibly();
			process.waitFor(10, TimeUnit.SECONDS);
			System.out.println("Rust host output:\n" + output);
		}
		assertTrue("Rust host should have printed a room code", output.toString().contains("ROOM_CODE="));
	}

	@Test
	public void rustJoinsAJavaHostThroughTheRelay() throws Exception {
		Path log = Files.createTempFile("ygopro3-rust-join-", ".log");
		try (EchoServer echo = new EchoServer()) {
			try (Ygopro3P2P.Host host = Ygopro3P2P.host(SecretKey.generate(), Collections.singletonList(RELAY), echo.port())) {
				Ticket ticket = host.ticket();
				Ticket relayOnly = new Ticket(new EndpointAddr(ticket.address().id(), ticket.address().relayUrls(), Collections.emptyList()), ticket.token());
				Process process = new ProcessBuilder(probe.toString(), "join", relayOnly.encode())
						.redirectErrorStream(true)
						.redirectOutput(log.toFile())
						.start();
				boolean exited = process.waitFor(45, TimeUnit.SECONDS);
				if (!exited) {
					process.destroyForcibly();
					process.waitFor(10, TimeUnit.SECONDS);
				}
				String output = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
				System.out.println("Rust join output:\n" + output);
				assertTrue("Rust join timed out. Output:\n" + output, exited);
				assertEquals("Rust join should succeed. Output:\n" + output, 0, process.exitValue());
				assertTrue("Rust join should echo through Java host. Output:\n" + output,
						output.contains("ECHO=RUST-JOIN-HELLO"));
			}
		}
		finally {
			Files.deleteIfExists(log);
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
			Thread thread = new Thread(this::acceptLoop, "interop-echo-accept");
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
				Thread echo = new Thread(() -> echo(socket), "interop-echo");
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
