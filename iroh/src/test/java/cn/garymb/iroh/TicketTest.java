package cn.garymb.iroh;

import org.junit.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class TicketTest {

	private static EndpointAddr address() throws Exception {
		EndpointId id = EndpointId.fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
		return new EndpointAddr(
				id,
				Collections.singletonList(URI.create("https://p2p.ygopro3.cn/")),
				Collections.singletonList(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 33445)));
	}

	@Test
	public void encodesBincodeAndRoundTrips() throws Exception {
		byte[] token = new byte[16];
		for (int i = 0; i < token.length; i++) {
			token[i] = (byte) i;
		}
		Ticket ticket = new Ticket(address(), token);
		String code = ticket.encode();
		System.out.println(code);
		assertTrue(code.startsWith("p2p://"));
		Ticket decoded = Ticket.decode(code);
		assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", decoded.address().id().toHex());
		assertEquals(Collections.singletonList(URI.create("https://p2p.ygopro3.cn/")), decoded.address().relayUrls());
		assertEquals(Collections.singletonList(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 33445)),
				decoded.address().directAddresses());
		assertArrayEquals(token, decoded.token());
	}

	@Test(expected = IllegalArgumentException.class)
	public void rejectsEmptyAddresses() {
		byte[] token = new byte[16];
		new Ticket(EndpointAddr.of(EndpointId.fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")),
				token).encode();
	}

	@Test(expected = IllegalArgumentException.class)
	public void rejectsNonCanonicalBase64() throws Exception {
		Ticket ticket = new Ticket(address(), new byte[16]);
		String code = ticket.encode();
		// padding is not part of URL_SAFE_NO_PAD
		Ticket.decode(code.substring(0, 6) + "=" + code.substring(7));
	}

	@Test
	public void base64UrlMatchesTheJdkForEveryRemainder() {
		byte[] source = new byte[97];
		for (int i = 0; i < source.length; i++) {
			source[i] = (byte) (i * 37 + 11);
		}
		for (int length = 0; length <= source.length; length++) {
			byte[] data = Arrays.copyOf(source, length);
			String expected = Base64.getUrlEncoder().withoutPadding().encodeToString(data);
			assertEquals(expected, Base64Url.encode(data));
			assertArrayEquals(data, Base64Url.decode(expected));
		}
	}
}
