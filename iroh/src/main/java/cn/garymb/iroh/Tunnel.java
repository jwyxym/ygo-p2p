package cn.garymb.iroh;

import tech.kwik.core.QuicConnection;
import tech.kwik.core.QuicStream;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * One YGOPro3 tunnel: a QUIC bidirectional stream carrying a raw TCP connection. The host and the joiner both copy
 * bytes in both directions until each side has finished; half-closing TCP (or the QUIC send side) does not cut off
 * the other direction.
 */
final class Tunnel implements AutoCloseable {

	private static final Logger LOG = Logger.getLogger(Tunnel.class.getName());
	private static final int BUFFER_SIZE = 16 * 1024;

	private final QuicConnection connection;
	private final QuicStream stream;
	private final Runnable onClosed;
	private final AtomicBoolean closed = new AtomicBoolean();
	private final AtomicReference<IOException> failure = new AtomicReference<>();
	private final CountDownLatch finished = new CountDownLatch(2);
	private volatile Socket socket;

	Tunnel(QuicConnection connection, QuicStream stream, Runnable onClosed) {
		this.connection = connection;
		this.stream = stream;
		this.onClosed = onClosed;
	}

	/** Copies between the socket and the QUIC stream, blocking until both directions have finished. */
	void forward(Socket socket) throws IOException {
		this.socket = socket;
		try {
			socket.setTcpNoDelay(true);
			InputStream tcpIn = socket.getInputStream();
			OutputStream tcpOut = socket.getOutputStream();
			InputStream quicIn = stream.getInputStream();
			OutputStream quicOut = stream.getOutputStream();
			Threads.start("ygopro3-tcp-to-quic", () -> {
				try {
					copy(tcpIn, quicOut);
					quicOut.close();
				}
				catch (IOException e) {
					fail(e);
				}
				finally {
					finished.countDown();
				}
			});
			Threads.start("ygopro3-quic-to-tcp", () -> {
				try {
					copy(quicIn, tcpOut);
					try {
						socket.shutdownOutput();
					}
					catch (IOException e) {
						fail(e);
					}
				}
				catch (IOException e) {
					fail(e);
				}
				finally {
					finished.countDown();
				}
			});
			try {
				finished.await();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				fail(new IOException("interrupted while tunnelling", e));
			}
			IOException error = failure.get();
			if (error != null) {
				throw error;
			}
		}
		finally {
			close();
		}
	}

	private static void copy(InputStream in, OutputStream out) throws IOException {
		byte[] buffer = new byte[BUFFER_SIZE];
		while (true) {
			int read = in.read(buffer);
			if (read < 0) {
				return;
			}
			if (read > 0) {
				out.write(buffer, 0, read);
				out.flush();
			}
		}
	}

	private void fail(IOException error) {
		failure.compareAndSet(null, error);
		close();
	}

	@Override
	public void close() {
		if (!closed.compareAndSet(false, true)) {
			return;
		}
		Socket current = socket;
		if (current != null) {
			try {
				current.close();
			}
			catch (IOException e) {
				LOG.log(Level.FINE, "error closing local tunnel socket", e);
			}
		}
		try {
			stream.abortReading(0);
			stream.resetStream(0);
		}
		catch (RuntimeException e) {
			LOG.log(Level.FINE, "error closing QUIC stream", e);
		}
		if (connection != null) {
			try {
				connection.close(0, "P2P tunnel closed");
			}
			catch (RuntimeException e) {
				LOG.log(Level.FINE, "error closing QUIC connection", e);
			}
		}
		if (onClosed != null) {
			onClosed.run();
		}
	}
}
