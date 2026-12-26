package cn.garymb.iroh;

import org.junit.Test;
import tech.kwik.core.crypto.ChaCha20;
import tech.kwik.core.impl.Role;
import tech.kwik.core.impl.Version;
import tech.kwik.core.log.NullLogger;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * Checks the BouncyCastle-based ChaCha20 implementation against the QUIC RFC 9001 A.5 test vector.
 */
public class ChaCha20Test {

	private static final byte[] SECRET = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
	private static final byte[] KEY = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
	private static final byte[] IV = hex("e0459b3474bdd0e44a41c144");
	private static final byte[] HP = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
	private static final byte[] NONCE = hex("e0459b3474bdd0e46d417eb0");
	private static final byte[] HEADER = hex("4200bff4");
	private static final byte[] CIPHERTEXT = hex("655e5cd55c41f69080575d7999c25a5bfb");
	private static final byte[] SAMPLE = hex("5e5cd55c41f69080575d7999c25a5bfb");

	@Test
	public void derivesQuicKeysAndProtectsThePacket() throws Exception {
		VisibleChaCha20 chacha = new VisibleChaCha20(SECRET);
		assertArrayEquals(KEY, chacha.key());
		assertArrayEquals(IV, chacha.getIv());
		assertArrayEquals(HP, chacha.getHp());

		byte[] plaintext = new byte[]{1};
		byte[] encrypted = chacha.aeadEncrypt(HEADER, plaintext, NONCE);
		assertArrayEquals(CIPHERTEXT, encrypted);
		assertArrayEquals(plaintext, chacha.aeadDecrypt(HEADER, encrypted, NONCE));
		assertArrayEquals(hex("aefefe7d03"), chacha.createHeaderProtectionMask(SAMPLE));
	}

	private static byte[] hex(String text) {
		byte[] bytes = new byte[text.length() / 2];
		for (int i = 0; i < bytes.length; i++) {
			bytes[i] = (byte) Integer.parseInt(text.substring(i * 2, i * 2 + 2), 16);
		}
		return bytes;
	}

	private static final class VisibleChaCha20 extends ChaCha20 {

		VisibleChaCha20(byte[] secret) {
			super(Version.QUIC_version_1, Role.Server, false, secret, null, new NullLogger());
		}

		byte[] key() {
			return key;
		}
	}
}
