package cn.garymb.iroh;

import java.security.KeyPair;
import java.security.SecureRandom;

/**
 * An iroh secret key: a 32-byte Ed25519 seed (RFC 8032), from which the endpoint id is derived.
 */
public final class SecretKey {

	private final byte[] seed;
	private final KeyPair keyPair;

	private SecretKey(byte[] seed) {
		if (seed.length != 32) {
			throw new IllegalArgumentException("secret key must be 32 bytes");
		}
		this.seed = seed.clone();
		this.keyPair = IrohCrypto.keyPairFromSeed(this.seed);
	}

	public static SecretKey generate() {
		byte[] seed = new byte[32];
		new SecureRandom().nextBytes(seed);
		return new SecretKey(seed);
	}

	public static SecretKey fromBytes(byte[] seed) {
		return new SecretKey(seed);
	}

	public static SecretKey fromHex(String hex) {
		return new SecretKey(Hex.decode(hex));
	}

	public EndpointId endpointId() {
		return EndpointId.fromPublicKey(keyPair.getPublic());
	}

	public KeyPair keyPair() {
		return keyPair;
	}

	public byte[] toBytes() {
		return seed.clone();
	}
}
