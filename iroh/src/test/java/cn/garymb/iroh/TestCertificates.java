package cn.garymb.iroh;

import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.x509.X509V3CertificateGenerator;

import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Date;

final class TestCertificates {

	static final char[] PASSWORD = "iroh-test".toCharArray();
	static final String ALIAS = "server";

	private TestCertificates() {
	}

	static KeyStore selfSignedLocalhost() throws Exception {
		IrohCrypto.ensureProvider();
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(256);
		KeyPair keyPair = generator.generateKeyPair();
		long now = System.currentTimeMillis();
		X509V3CertificateGenerator certificateGenerator = new X509V3CertificateGenerator();
		certificateGenerator.setSerialNumber(BigInteger.ONE);
		certificateGenerator.setIssuerDN(new X500Principal("CN=localhost"));
		certificateGenerator.setSubjectDN(new X500Principal("CN=localhost"));
		certificateGenerator.setNotBefore(new Date(now - 60_000));
		certificateGenerator.setNotAfter(new Date(now + 3_600_000));
		certificateGenerator.setPublicKey(keyPair.getPublic());
		certificateGenerator.setSignatureAlgorithm("SHA256withECDSA");
		certificateGenerator.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName[] {
				new GeneralName(GeneralName.dNSName, "localhost"),
				new GeneralName(GeneralName.iPAddress, "127.0.0.1")
		}));
		X509Certificate certificate = certificateGenerator.generate(keyPair.getPrivate());
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		keyStore.load(null, null);
		keyStore.setKeyEntry(ALIAS, keyPair.getPrivate(), PASSWORD, new X509Certificate[] {certificate});
		return keyStore;
	}

	static X509TrustManager trustAll() {
		return new X509TrustManager() {
			@Override
			public void checkClientTrusted(X509Certificate[] chain, String authType) {
			}

			@Override
			public void checkServerTrusted(X509Certificate[] chain, String authType) {
			}

			@Override
			public X509Certificate[] getAcceptedIssuers() {
				return new X509Certificate[0];
			}
		};
	}
}
