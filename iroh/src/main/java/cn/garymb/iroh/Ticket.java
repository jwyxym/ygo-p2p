package cn.garymb.iroh;

import java.io.ByteArrayOutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * A YGOPro3 P2P room ticket, exactly as its Rust side encodes it: bincode 2 (standard configuration) of
 * {@code Ticket { address: EndpointAddr, token: [u8; 16] }}, prefixed with {@code p2p://} and base64url-encoded
 * without padding.
 *
 * An iroh {@code EndpointAddr} is the 32-byte endpoint id followed by a sorted set of transport addresses. A relay
 * address is the variant tag 0 and a UTF-8 URL with a bincode length prefix; an IP address is the variant tag 1,
 * the socket address family (0 = IPv4, 1 = IPv6), the raw address bytes, and the port as a bincode varint.
 */
public final class Ticket {

	public static final String PREFIX = "p2p://";
	public static final int MAX_CODE_LENGTH = 8192;
	public static final int TOKEN_LENGTH = 16;
	private static final int MAX_ADDRESSES = 32;
	private static final int MAX_RELAY_URL_LENGTH = 4096;

	private final EndpointAddr address;
	private final byte[] token;

	public Ticket(EndpointAddr address, byte[] token) {
		if (address == null) {
			throw new IllegalArgumentException("address is required");
		}
		if (token == null || token.length != TOKEN_LENGTH) {
			throw new IllegalArgumentException("room token must be 16 bytes");
		}
		this.address = address;
		this.token = token.clone();
	}

	public EndpointAddr address() {
		return address;
	}

	public byte[] token() {
		return token.clone();
	}

	/** Encodes this ticket as a {@code p2p://} room code. */
	public String encode() {
		List<String> relays = sortedRelays(address.relayUrls());
		List<InetSocketAddress> ips = sortedAddresses(address.directAddresses());
		if (relays.size() + ips.size() == 0) {
			throw new IllegalArgumentException("Invalid P2P endpoint addresses");
		}
		if (relays.size() + ips.size() > MAX_ADDRESSES) {
			throw new IllegalArgumentException("Invalid P2P endpoint addresses");
		}
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		writeBytes(bytes, address.id().toBytes());
		writeVarint(bytes, relays.size() + ips.size());
		for (String relay : relays) {
			byte[] url = relay.getBytes(StandardCharsets.UTF_8);
			writeVarint(bytes, 0); // TransportAddr::Relay
			writeVarint(bytes, url.length);
			writeBytes(bytes, url);
		}
		for (InetSocketAddress ip : ips) {
			byte[] raw = ip.getAddress().getAddress();
			writeVarint(bytes, 1); // TransportAddr::Ip
			writeVarint(bytes, raw.length == 4 ? 0 : 1); // SocketAddr::V4 / V6
			writeBytes(bytes, raw);
			writeVarint(bytes, ip.getPort());
		}
		writeBytes(bytes, token);
		String code = PREFIX + Base64Url.encode(bytes.toByteArray());
		if (code.length() > MAX_CODE_LENGTH) {
			throw new IllegalArgumentException("P2P room code is too long");
		}
		return code;
	}

	/** Decodes a room code, rejecting anything the Rust side would reject and trailing input. */
	public static Ticket decode(String input) {
		if (input == null) {
			throw new IllegalArgumentException("Invalid P2P room code prefix");
		}
		String code = input.trim();
		if (code.length() > MAX_CODE_LENGTH) {
			throw new IllegalArgumentException("P2P room code is too long");
		}
		if (!code.startsWith(PREFIX)) {
			throw new IllegalArgumentException("Invalid P2P room code prefix");
		}
		String payload = code.substring(PREFIX.length());
		if (payload.isEmpty()) {
			throw new IllegalArgumentException("Invalid P2P room code encoding");
		}
		for (int i = 0; i < payload.length(); i++) {
			char c = payload.charAt(i);
			if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_') {
				throw new IllegalArgumentException("Invalid P2P room code encoding");
			}
		}
		byte[] bytes;
		try {
			bytes = Base64Url.decode(payload);
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("Invalid P2P room code encoding", e);
		}
		if (!payload.equals(Base64Url.encode(bytes))) {
			throw new IllegalArgumentException("Invalid P2P room code encoding");
		}
		Reader reader = new Reader(bytes);
		EndpointId id;
		try {
			id = EndpointId.fromBytes(reader.readBytes(32));
			// iroh validates that the id is a curve point when deserializing a PublicKey.
			id.toPublicKey();
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("Invalid P2P endpoint id", e);
		}
		long count = reader.readVarint();
		if (count < 1 || count > MAX_ADDRESSES) {
			throw new IllegalArgumentException("Invalid P2P endpoint addresses");
		}
		List<URI> relays = new ArrayList<>();
		List<InetSocketAddress> ips = new ArrayList<>();
		for (int i = 0; i < count; i++) {
			long variant = reader.readVarint();
			if (variant == 0) {
				long length = reader.readVarint();
				if (length < 0 || length > MAX_RELAY_URL_LENGTH) {
					throw new IllegalArgumentException("Invalid P2P relay URL");
				}
				String text = new String(reader.readBytes((int) length), StandardCharsets.UTF_8);
				URI url;
				try {
					url = URI.create(text);
				}
				catch (IllegalArgumentException e) {
					throw new IllegalArgumentException("Invalid P2P relay URL", e);
				}
				if (url.getScheme() == null || !(url.getScheme().equalsIgnoreCase("http") || url.getScheme().equalsIgnoreCase("https"))
						|| url.getHost() == null || url.getHost().isEmpty()) {
					throw new IllegalArgumentException("Invalid P2P relay URL");
				}
				if (!relays.contains(url)) {
					relays.add(url);
				}
			}
			else if (variant == 1) {
				long family = reader.readVarint();
				if (family != 0 && family != 1) {
					throw new IllegalArgumentException("Invalid P2P endpoint address family");
				}
				int length = family == 0 ? 4 : 16;
				byte[] raw = reader.readBytes(length);
				long port = reader.readVarint();
				if (port < 0 || port > 65535) {
					throw new IllegalArgumentException("Invalid P2P endpoint address port");
				}
				InetAddress address;
				try {
					address = InetAddress.getByAddress(raw);
				}
				catch (UnknownHostException e) {
					throw new IllegalArgumentException("Invalid P2P endpoint address", e);
				}
				if (family == 0 && !(address instanceof Inet4Address) || family == 1 && !(address instanceof Inet6Address)) {
					throw new IllegalArgumentException("Invalid P2P endpoint address");
				}
				InetSocketAddress socket = new InetSocketAddress(address, (int) port);
				if (!ips.contains(socket)) {
					ips.add(socket);
				}
			}
			else {
				throw new IllegalArgumentException("Unsupported P2P transport address");
			}
		}
		byte[] token = reader.readBytes(TOKEN_LENGTH);
		if (reader.remaining() != 0) {
			throw new IllegalArgumentException("Invalid P2P room code trailing data");
		}
		return new Ticket(new EndpointAddr(id, relays, ips), token);
	}

	private static List<String> sortedRelays(List<URI> urls) {
		Set<String> unique = new LinkedHashSet<>();
		for (URI url : urls) {
			// The URL crate always serializes a URL with an empty path as "/".
			String text = url.toString();
			if (url.getRawPath() == null || url.getRawPath().isEmpty()) {
				text = text + "/";
			}
			unique.add(text);
		}
		List<String> sorted = new ArrayList<>(unique);
		sorted.sort(Comparator.naturalOrder());
		return sorted;
	}

	private static List<InetSocketAddress> sortedAddresses(List<InetSocketAddress> addresses) {
		List<InetSocketAddress> sorted = new ArrayList<>(new LinkedHashSet<>(addresses));
		sorted.sort((left, right) -> {
			byte[] a = left.getAddress().getAddress();
			byte[] b = right.getAddress().getAddress();
			if (a.length != b.length) {
				return Integer.compare(a.length, b.length);
			}
			for (int i = 0; i < a.length; i++) {
				int compared = Integer.compare(a[i] & 0xff, b[i] & 0xff);
				if (compared != 0) {
					return compared;
				}
			}
			return Integer.compare(left.getPort(), right.getPort());
		});
		return sorted;
	}

	private static void writeBytes(ByteArrayOutputStream out, byte[] bytes) {
		out.write(bytes, 0, bytes.length);
	}

	private static void writeVarint(ByteArrayOutputStream out, long value) {
		if (value < 0) {
			throw new IllegalArgumentException("negative bincode varint");
		}
		if (value < 251) {
			out.write((int) value);
		}
		else if (value <= 0xffffL) {
			out.write(251);
			out.write((int) value);
			out.write((int) (value >>> 8));
		}
		else if (value <= 0xffffffffL) {
			out.write(252);
			out.write((int) value);
			out.write((int) (value >>> 8));
			out.write((int) (value >>> 16));
			out.write((int) (value >>> 24));
		}
		else {
			out.write(253);
			for (int i = 0; i < 8; i++) {
				out.write((int) (value >>> (8 * i)));
			}
		}
	}

	private static final class Reader {
		private final ByteBuffer buffer;

		Reader(byte[] bytes) {
			this.buffer = ByteBuffer.wrap(bytes);
		}

		long readVarint() {
			if (!buffer.hasRemaining()) {
				throw new IllegalArgumentException("Invalid P2P room code");
			}
			int first = buffer.get() & 0xff;
			if (first < 251) {
				return first;
			}
			if (first == 251) {
				return readUnsigned(2);
			}
			if (first == 252) {
				return readUnsigned(4);
			}
			if (first == 253) {
				return readUnsigned(8);
			}
			throw new IllegalArgumentException("Invalid P2P room code varint");
		}

		private long readUnsigned(int length) {
			if (buffer.remaining() < length) {
				throw new IllegalArgumentException("Invalid P2P room code");
			}
			long value = 0;
			for (int i = 0; i < length; i++) {
				value |= (long) (buffer.get() & 0xff) << (8 * i);
			}
			if (value < 0) {
				throw new IllegalArgumentException("Invalid P2P room code varint");
			}
			return value;
		}

		byte[] readBytes(int length) {
			if (length < 0 || buffer.remaining() < length) {
				throw new IllegalArgumentException("Invalid P2P room code");
			}
			byte[] bytes = new byte[length];
			buffer.get(bytes);
			return bytes;
		}

		int remaining() {
			return buffer.remaining();
		}
	}
}
