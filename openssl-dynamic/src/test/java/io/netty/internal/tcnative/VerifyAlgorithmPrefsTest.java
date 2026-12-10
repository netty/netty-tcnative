/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.internal.tcnative;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The handshakes with the algorithms are tested in the {@code boringssl-static} module, here it is checked that the
 * native libraries that don't support them report it.
 */
public class VerifyAlgorithmPrefsTest extends AbstractNativeTest {

    // SignatureScheme values, see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
    private static final int ECDSA_SECP256R1_SHA256 = 0x0403;
    private static final int RSA_PSS_RSAE_SHA256 = 0x0804;

    private static boolean isSupported() {
        String version = SSL.versionString();
        return version.startsWith("BoringSSL") || version.startsWith("AWS-LC");
    }

    @Test
    public void testInvalidArguments() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            assertThrows(NullPointerException.class, () -> SSLContext.setVerifyAlgorithmPrefs(ctx, null));
            assertThrows(NullPointerException.class, () -> SSL.setVerifyAlgorithmPrefs(ssl, null));
            assertThrows(IllegalArgumentException.class, () -> SSLContext.setVerifyAlgorithmPrefs(ctx, new int[0]));
            assertThrows(IllegalArgumentException.class, () -> SSL.setVerifyAlgorithmPrefs(ssl, new int[0]));
            for (int invalid : new int[] { -1, 0x10000 }) {
                assertThrows(IllegalArgumentException.class,
                        () -> SSLContext.setVerifyAlgorithmPrefs(ctx, new int[] { ECDSA_SECP256R1_SHA256, invalid }));
                assertThrows(IllegalArgumentException.class,
                        () -> SSL.setVerifyAlgorithmPrefs(ssl, new int[] { ECDSA_SECP256R1_SHA256, invalid }));
            }
        } finally {
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testSetVerifyAlgorithmPrefs() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            // Only BoringSSL and AWS-LC support it.
            int[] prefs = { ECDSA_SECP256R1_SHA256, RSA_PSS_RSAE_SHA256 };
            assertEquals(isSupported(), SSLContext.setVerifyAlgorithmPrefs(ctx, prefs));
            assertEquals(isSupported(), SSL.setVerifyAlgorithmPrefs(ssl, prefs));
        } finally {
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testRejectedAlgorithms() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            // A duplicate and an id that is no signature algorithm are rejected without an exception.
            for (int[] rejected : new int[][] {
                    { ECDSA_SECP256R1_SHA256, ECDSA_SECP256R1_SHA256 }, { ECDSA_SECP256R1_SHA256, 0xFFFF } }) {
                assertFalse(SSLContext.setVerifyAlgorithmPrefs(ctx, rejected));
                assertFalse(SSL.setVerifyAlgorithmPrefs(ssl, rejected));
            }
        } finally {
            // The native library leaves an error behind, which would make a later handshake of this thread fail.
            SSL.clearError();
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }
}
