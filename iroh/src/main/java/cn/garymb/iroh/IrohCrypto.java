package cn.garymb.iroh;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import tech.kwik.agent15.engine.impl.BouncyCastleSupport;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Ed25519 keys and signatures for every supported Android API level. Android only provides a usable Ed25519
 * implementation from API 33, so the library always uses its bundled BouncyCastle provider.
 */
public final class IrohCrypto {

	public static final String PROVIDER_NAME = BouncyCastleSupport.PROVIDER_NAME;

	private static final byte[] PKCS8_PREFIX = Hex.decode("302e020100300506032b657004220420");
	private static final byte[] SPKI_PREFIX = Hex.decode("302a300506032b6570032100");

	static {
		ensureProvider();
	}

	private IrohCrypto() {
	}

	public static synchronized void ensureProvider() {
		BouncyCastleSupport.ensureProvider();
	}

	private static Provider provider() {
		ensureProvider();
		return Security.getProvider(PROVIDER_NAME);
	}

	public static KeyPair keyPairFromSeed(byte[] seed) {
		if (seed.length != 32) {
			throw new IllegalArgumentException("secret key must be 32 bytes");
		}
		byte[] publicKey = new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
		try {
			KeyFactory factory = KeyFactory.getInstance("Ed25519", provider());
			PublicKey pub = factory.generatePublic(new X509EncodedKeySpec(encodedPublicKey(publicKey)));
			PrivateKey priv = factory.generatePrivate(new PKCS8EncodedKeySpec(encodedPrivateKey(seed)));
			return new KeyPair(pub, priv);
		}
		catch (NoSuchAlgorithmException | InvalidKeySpecException | IllegalArgumentException e) {
			throw new IllegalStateException("Ed25519 is unavailable", e);
		}
	}

	public static PublicKey publicKeyFromRaw(byte[] raw) {
		if (raw.length != 32) {
			throw new IllegalArgumentException("endpoint id must be 32 bytes");
		}
		try {
			KeyFactory factory = KeyFactory.getInstance("Ed25519", provider());
			return factory.generatePublic(new X509EncodedKeySpec(encodedPublicKey(raw)));
		}
		catch (NoSuchAlgorithmException | InvalidKeySpecException | IllegalArgumentException e) {
			throw new IllegalStateException("Ed25519 is unavailable", e);
		}
	}

	public static boolean isEd25519PublicKey(PublicKey publicKey) {
		if (publicKey == null) {
			return false;
		}
		byte[] encoded = publicKey.getEncoded();
		if (encoded == null || encoded.length != SPKI_PREFIX.length + 32) {
			return false;
		}
		for (int i = 0; i < SPKI_PREFIX.length; i++) {
			if (encoded[i] != SPKI_PREFIX[i]) {
				return false;
			}
		}
		return true;
	}

	public static Signature signature() {
		try {
			return Signature.getInstance("Ed25519", provider());
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("Ed25519 is unavailable", e);
		}
	}

	private static byte[] encodedPublicKey(byte[] raw) {
		byte[] encoded = new byte[SPKI_PREFIX.length + raw.length];
		System.arraycopy(SPKI_PREFIX, 0, encoded, 0, SPKI_PREFIX.length);
		System.arraycopy(raw, 0, encoded, SPKI_PREFIX.length, raw.length);
		return encoded;
	}

	private static byte[] encodedPrivateKey(byte[] seed) {
		byte[] encoded = new byte[PKCS8_PREFIX.length + seed.length];
		System.arraycopy(PKCS8_PREFIX, 0, encoded, 0, PKCS8_PREFIX.length);
		System.arraycopy(seed, 0, encoded, PKCS8_PREFIX.length, seed.length);
		return encoded;
	}
}
