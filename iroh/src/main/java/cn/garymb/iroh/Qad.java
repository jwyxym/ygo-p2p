package cn.garymb.iroh;

import tech.kwik.core.QuicClientConnection;
import tech.kwik.core.socket.SharedEndpoint;

import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.threeten.bp.Duration;

/**
 * QUIC Address Discovery (QAD), as used by iroh 1.4.1. The endpoint opens a QUIC connection to the relay's QAD
 * listener and the relay reports the address it observes in OBSERVED_ADDRESS frames. iroh's server uses the ALPN
 * {@code /iroh-qad/0} on UDP port 7842 and only needs the handshake; no streams are opened.
 *
 * The connection is made through the endpoint's shared QUIC socket, so the reported address is the external address
 * of that socket, including its port. A separate socket would report a different (useless) mapping.
 */
final class Qad {

	static final String ALPN = "/iroh-qad/0";
	static final int PORT = 7842;

	private Qad() {
	}

	/**
	 * Probes one relay, using only the address family of the transport. The connection is closed after the first
	 * report; the reported port is the relay's view of the endpoint socket and is therefore what direct peers need.
	 */
	static InetSocketAddress probe(URI relayUrl, boolean ipv6, SharedEndpoint sharedEndpoint, X509TrustManager trustManager)
			throws IOException {
		return probe(relayUrl, PORT, ipv6, sharedEndpoint, trustManager);
	}

	static InetSocketAddress probe(URI relayUrl, int port, boolean ipv6, SharedEndpoint sharedEndpoint,
								   X509TrustManager trustManager) throws IOException {
		if (!"https".equalsIgnoreCase(relayUrl.getScheme())) {
			throw new IOException("QAD requires a TLS relay URL: " + relayUrl);
		}
		String host = relayUrl.getHost();
		if (host == null || host.isEmpty()) {
			throw new IOException("relay URL has no host: " + relayUrl);
		}
		// kwik's "prefer" option falls back to the other family. QAD probes one family deliberately, so skip a
		// relay without that address instead of measuring the same IPv4 socket twice.
		if (!hasFamily(host, ipv6)) {
			throw new IOException("relay has no " + (ipv6 ? "IPv6" : "IPv4") + " address: " + relayUrl);
		}
		QuicClientConnection.Builder builder = QuicClientConnection.newBuilder()
				.host(host)
				.port(port)
				.applicationProtocol(ALPN)
				.addressDiscovery(false, true)
				.sharedEndpoint(sharedEndpoint)
				.connectTimeout(Duration.ofSeconds(5))
				.maxIdleTimeout(Duration.ofSeconds(10))
				.logger(Endpoint.kwikLogger());
		if (ipv6) {
			builder.preferIPv6();
		}
		else {
			builder.preferIPv4();
		}
		if (trustManager != null) {
			builder.customTrustManager(trustManager);
		}
		QuicClientConnection connection = builder.build();
		CountDownLatch observed = new CountDownLatch(1);
		AtomicReference<InetSocketAddress> address = new AtomicReference<>();
		connection.setObservedAddressListener(value -> {
			address.compareAndSet(null, value);
			observed.countDown();
		});
		try {
			connection.connect();
			InetSocketAddress immediate = connection.getObservedAddress();
			if (immediate != null) {
				address.compareAndSet(null, immediate);
				observed.countDown();
			}
			boolean received;
			try {
				received = observed.await(5, TimeUnit.SECONDS);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IOException("interrupted while waiting for QAD", e);
			}
			if (!received) {
				throw new IOException("no QAD observed address from " + relayUrl);
			}
			InetSocketAddress result = address.get();
			if (result == null || result.getAddress() == null) {
				throw new IOException("empty QAD observed address from " + relayUrl);
			}
			InetAddress canonical = LocalNetwork.canonical(result.getAddress());
			if (canonical.isAnyLocalAddress()) {
				throw new IOException("unusable QAD observed address " + result);
			}
			return new InetSocketAddress(canonical, result.getPort());
		}
		finally {
			connection.close();
		}
	}

	private static boolean hasFamily(String host, boolean ipv6) throws IOException {
		try {
			for (InetAddress address : InetAddress.getAllByName(host)) {
				if (ipv6 ? address instanceof Inet6Address : address instanceof Inet4Address) {
					return true;
				}
			}
		}
		catch (UnknownHostException e) {
			throw new IOException("cannot resolve relay " + host, e);
		}
		return false;
	}
}
