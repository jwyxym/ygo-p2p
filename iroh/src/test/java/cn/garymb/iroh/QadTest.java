package cn.garymb.iroh;

import org.junit.Assume;
import org.junit.Test;
import org.threeten.bp.Duration;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.server.ApplicationProtocolConnection;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnector;

import java.net.BindException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.security.KeyStore;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class QadTest {

	@Test
	public void qadServerReportsTheSharedSocketAddress() throws Exception {
		KeyStore keyStore = TestCertificates.selfSignedLocalhost();
		try (QadServer server = QadServer.start(0, keyStore)) {
			try (Endpoint client = Endpoint.builder(SecretKey.generate())
					.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
					.build()) {
				InetSocketAddress observed = Qad.probe(URI.create("https://localhost"), server.port(), false,
						client.sharedEndpoint(), TestCertificates.trustAll());
				assertNotNull(observed);
				assertTrue(observed.getAddress().isLoopbackAddress());
				assertEquals(client.localAddress().getPort(), observed.getPort());
				System.out.println("QAD observed " + observed + " for local port " + client.localAddress().getPort());
			}
		}
	}

	@Test
	public void endpointPublishesQadAddressesFromItsOwnSocket() throws Exception {
		KeyStore keyStore = TestCertificates.selfSignedLocalhost();
		QadServer server;
		try {
			server = QadServer.start(Qad.PORT, keyStore);
		}
		catch (BindException e) {
			Assume.assumeNoException("QAD port is already in use", e);
			return;
		}
		try (QadServer ignored = server;
			 Endpoint endpoint = Endpoint.builder(SecretKey.generate())
					 .bind(new InetSocketAddress(0))
					 .relays(Collections.singletonList(URI.create("https://localhost")))
					 .relayTrustManager(TestCertificates.trustAll())
					 .blockOnRelay(false)
					 .build()) {
			assertTrue("direct address discovery did not publish anything", endpoint.awaitDirectAddresses(Duration.ofSeconds(10)));
			InetSocketAddress own = new InetSocketAddress(LocalNetwork.canonical(InetAddress.getLoopbackAddress()),
					endpoint.localAddress().getPort());
			boolean found = false;
			long deadline = System.nanoTime() + 6_000_000_000L;
			while (System.nanoTime() < deadline) {
				if (endpoint.addr().directAddresses().contains(own)) {
					found = true;
					break;
				}
				Thread.sleep(50);
			}
			assertTrue("QAD address " + own + " missing from " + endpoint.addr().directAddresses(), found);
			System.out.println("endpoint direct addresses " + endpoint.addr().directAddresses());
		}
	}

	/**
	 * A TLS 1.3 server that advertises the peer address in OBSERVED_ADDRESS frames, like iroh's QAD listener.
	 */
	private static final class QadServer implements AutoCloseable {
		private final DatagramSocket socket;
		private final ServerConnector connector;

		private QadServer(DatagramSocket socket, ServerConnector connector) {
			this.socket = socket;
			this.connector = connector;
		}

		static QadServer start(int port, KeyStore keyStore) throws Exception {
			DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
			ServerConnector connector;
			try {
				connector = ServerConnector.builder()
						.withSocket(socket)
						.withKeyStore(keyStore, TestCertificates.ALIAS, TestCertificates.PASSWORD)
						.withLogger(Endpoint.kwikLogger())
						.build();
			}
			catch (Exception e) {
				socket.close();
				throw e;
			}
			connector.registerApplicationProtocol(Qad.ALPN, new ApplicationProtocolConnectionFactory() {
				@Override
				public ApplicationProtocolConnection createConnection(String protocol, QuicConnection connection) {
					return new ApplicationProtocolConnection() {
					};
				}

				@Override
				public int maxConcurrentPeerInitiatedUnidirectionalStreams() {
					return 0;
				}

				@Override
				public int maxConcurrentPeerInitiatedBidirectionalStreams() {
					return 0;
				}

				@Override
				public boolean sendObservedAddressReports() {
					return true;
				}
			});
			connector.start();
			return new QadServer(socket, connector);
		}

		int port() {
			return socket.getLocalPort();
		}

		@Override
		public void close() {
			connector.close();
			socket.close();
		}
	}
}
