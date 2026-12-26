package cn.garymb.iroh;

import org.junit.Test;

import java.net.URI;
import org.threeten.bp.Duration;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class CryptoAndRelayTest {

	@Test
	public void derivesTheRfc8032TestVectorKey() {
		SecretKey key = SecretKey.fromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
		assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", key.endpointId().toHex());
		assertTrue(key.endpointId().matches(key.keyPair().getPublic()));
		assertEquals(key.endpointId(), EndpointId.fromPublicKey(key.keyPair().getPublic()));
	}

	@Test
	public void authenticatesWithTheYgopro3Relay() throws Exception {
		SecretKey key = SecretKey.fromBytes(new byte[32]);
		try (RelayTransport relay = RelayTransport.connect(URI.create("https://p2p.ygopro3.cn/"), key, Duration.ofSeconds(20))) {
			System.out.println("relay protocol: " + relay.protocol() + ", connections: " + relay.connectionCount());
			assertTrue("relay did not confirm authentication", relay.isConnected());
		}
	}
}
