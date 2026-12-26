/*
 * Copyright © 2026 Peter Doornbosch
 *
 * This file is part of Agent15, an implementation of TLS 1.3 in Java.
 *
 * Agent15 is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 *
 * Agent15 is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for
 * more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
package tech.kwik.agent15.engine.impl;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import tech.kwik.agent15.engine.KeyExchange;
import tech.kwik.agent15.engine.SignatureAlgorithm;

import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.util.Set;

/**
 * BouncyCastle support. It provides X25519/ECDSA without JDK APIs that Android lacks, and it is the only Ed25519
 * implementation available below Android API 33, so the Android library makes it a mandatory runtime dependency.
 * Set system property {@code tech.kwik.agent15.bouncycastle} to {@code false} to use the JDK for non-Ed25519
 * algorithms anyway.
 *
 * <p>Android ships its own provider named "BC" below API 33. That provider has no Ed25519 implementation, so the
 * bundled BouncyCastle provider is registered under a private name instead of colliding with the platform provider.
 */
public final class BouncyCastleSupport {

    public static final String PROVIDER_NAME = "IrohBC";
    static final boolean AVAILABLE = detect();

    static {
        ensureProvider();
    }

    private BouncyCastleSupport() {
    }

    private static boolean detect() {
        if ("false".equalsIgnoreCase(System.getProperty("tech.kwik.agent15.bouncycastle"))) {
            return false;
        }
        try {
            Class.forName("org.bouncycastle.math.ec.rfc7748.X25519", false, BouncyCastleSupport.class.getClassLoader());
            Class.forName("org.bouncycastle.crypto.signers.ECDSASigner", false, BouncyCastleSupport.class.getClassLoader());
            return true;
        }
        catch (ClassNotFoundException | LinkageError notAvailable) {
            return false;
        }
    }

    /** Registers the bundled BouncyCastle implementation under a name that does not collide with Android's "BC". */
    public static synchronized void ensureProvider() {
        if (Security.getProvider(PROVIDER_NAME) == null) {
            Security.addProvider(new Provider(PROVIDER_NAME, 1.79, "BouncyCastle 1.79 bundled for iroh") {
                private final BouncyCastleProvider delegate = new BouncyCastleProvider();

                @Override
                public Service getService(String type, String algorithm) {
                    return delegate.getService(type, algorithm);
                }

                @Override
                public Set<Service> getServices() {
                    return delegate.getServices();
                }
            });
        }
    }

    /** Whether the key is an Ed25519 SubjectPublicKeyInfo (44 bytes, fixed DER prefix). */
    public static boolean isEd25519PublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            return false;
        }
        byte[] encoded = publicKey.getEncoded();
        byte[] prefix = {
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
                0x70, 0x03, 0x21, 0x00
        };
        if (encoded == null || encoded.length != prefix.length + 32) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (encoded[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    static KeyExchange x25519() {
        return new BcX25519KeyExchange();
    }

    static KeyExchange x448() {
        return new BcX448KeyExchange();
    }

    static SignatureAlgorithm ecdsaSecp256r1Sha256() {
        return new BcEcdsaSecp256r1Sha256();
    }
}
