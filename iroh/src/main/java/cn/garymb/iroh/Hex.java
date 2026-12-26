package cn.garymb.iroh;

/**
 * Lower-case hexadecimal encoding without depending on java.util.HexFormat, which is not available on Android 8.
 */
public final class Hex {

	private static final char[] DIGITS = "0123456789abcdef".toCharArray();

	private Hex() {
	}

	public static byte[] decode(String value) {
		if (value == null || (value.length() & 1) != 0) {
			throw new IllegalArgumentException("invalid hex string");
		}
		byte[] result = new byte[value.length() / 2];
		for (int i = 0; i < result.length; i++) {
			int high = Character.digit(value.charAt(2 * i), 16);
			int low = Character.digit(value.charAt(2 * i + 1), 16);
			if (high < 0 || low < 0) {
				throw new IllegalArgumentException("invalid hex string");
			}
			result[i] = (byte) ((high << 4) | low);
		}
		return result;
	}

	public static String encode(byte[] value) {
		char[] result = new char[value.length * 2];
		for (int i = 0; i < value.length; i++) {
			int b = value[i] & 0xff;
			result[2 * i] = DIGITS[b >>> 4];
			result[2 * i + 1] = DIGITS[b & 0x0f];
		}
		return new String(result);
	}
}
