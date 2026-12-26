package cn.garymb.iroh;

import java.util.Arrays;

/**
 * Base64url without padding, as required by the YGOPro3 {@code p2p://} ticket format.
 *
 * <p>{@code java.util.Base64} and {@code java.time} are only present from Android API 26. Keeping this small helper
 * here lets the library run on the API 25 minimum without enabling core library desugaring in the consuming app.</p>
 */
final class Base64Url {

	private static final char[] ALPHABET =
			"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
	private static final int[] DECODE = new int[128];

	static {
		Arrays.fill(DECODE, -1);
		for (int i = 0; i < ALPHABET.length; i++) {
			DECODE[ALPHABET[i]] = i;
		}
	}

	private Base64Url() {
	}

	static String encode(byte[] data) {
		StringBuilder result = new StringBuilder((data.length * 4 + 2) / 3);
		int index = 0;
		while (index + 3 <= data.length) {
			int b0 = data[index++] & 0xff;
			int b1 = data[index++] & 0xff;
			int b2 = data[index++] & 0xff;
			result.append(ALPHABET[b0 >> 2]);
			result.append(ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
			result.append(ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]);
			result.append(ALPHABET[b2 & 0x3f]);
		}
		int remaining = data.length - index;
		if (remaining == 1) {
			int b0 = data[index] & 0xff;
			result.append(ALPHABET[b0 >> 2]);
			result.append(ALPHABET[(b0 & 0x03) << 4]);
		}
		else if (remaining == 2) {
			int b0 = data[index] & 0xff;
			int b1 = data[index + 1] & 0xff;
			result.append(ALPHABET[b0 >> 2]);
			result.append(ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
			result.append(ALPHABET[(b1 & 0x0f) << 2]);
		}
		return result.toString();
	}

	static byte[] decode(String text) {
		int length = text.length();
		if ((length & 3) == 1) {
			throw new IllegalArgumentException("Invalid base64url length");
		}
		byte[] result = new byte[(length * 3) / 4];
		int resultIndex = 0;
		int accumulator = 0;
		int bits = 0;
		for (int i = 0; i < length; i++) {
			char c = text.charAt(i);
			int value = c < DECODE.length ? DECODE[c] : -1;
			if (value < 0) {
				throw new IllegalArgumentException("Invalid base64url character");
			}
			accumulator = (accumulator << 6) | value;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				result[resultIndex++] = (byte) (accumulator >> bits);
			}
		}
		return resultIndex == result.length ? result : Arrays.copyOf(result, resultIndex);
	}
}
