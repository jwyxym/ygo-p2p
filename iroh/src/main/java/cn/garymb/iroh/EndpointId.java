package cn.garymb.iroh;

import java.security.PublicKey;
import java.util.Arrays;

/**
 * An iroh endpoint id: the 32-byte Ed25519 public key of an endpoint. It is also what the endpoint presents as its
 * raw public key (RFC 7250) in the TLS handshake, so a successful handshake proves the remote holds the key.
 */
public final class EndpointId {

	private final byte[] key;

	private EndpointId(byte[] key) {
		if (key.length != 32) {
			throw new IllegalArgumentException("endpoint id must be 32 bytes");
		}
		this.key = key.clone();
	}

	public static EndpointId fromBytes(byte[] key) {
		return new EndpointId(key);
	}

	public static EndpointId fromHex(String hex) {
		return new EndpointId(Hex.decode(hex));
	}

	public static EndpointId fromPublicKey(PublicKey publicKey) {
		if (!IrohCrypto.isEd25519PublicKey(publicKey)) {
			throw new IllegalArgumentException("not an Ed25519 public key");
		}
		byte[] spki = publicKey.getEncoded();
		// The SPKI prefix is fixed; the trailing 32 bytes are the raw Ed25519 key.
		return new EndpointId(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
	}

	public PublicKey toPublicKey() {
		return IrohCrypto.publicKeyFromRaw(key);
	}

	/**
	 * Whether the given key, e.g. the raw public key a peer authenticated with, is this endpoint id.
	 */
	public boolean matches(PublicKey publicKey) {
		try {
			return equals(fromPublicKey(publicKey));
		}
		catch (IllegalArgumentException e) {
			return false;
		}
	}

	public byte[] toBytes() {
		return key.clone();
	}

	public String toHex() {
		return Hex.encode(key);
	}

	@Override
	public boolean equals(Object o) {
		if (!(o instanceof EndpointId)) {
			return false;
		}
		EndpointId other = (EndpointId) o;
		return Arrays.equals(key, other.key);
	}

	@Override
	public int hashCode() {
		return Arrays.hashCode(key);
	}

	@Override
	public String toString() {
		return toHex();
	}
}
