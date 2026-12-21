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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Checks that an error which an earlier call left in the (thread-local) error queue doesn't make a later valid
 * operation fail, and that the methods which throw don't leave errors behind. Everything has to run on the same
 * thread as the failing call, which is the case as every test runs on a single thread.
 */
public class ErrorQueueTest extends AbstractNativeTest {

    private static final int ECDSA_SECP256R1_SHA256 = 0x0403;
    // A CERTIFICATE block whose content is no certificate.
    private static final String CORRUPT_CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    @AfterEach
    public void clearErrors() {
        SSL.clearError();
    }

    /**
     * Calls methods that fail and leave the reason in the error queue. The test is skipped if the native library
     * doesn't leave an error behind, as nothing would be checked then.
     */
    private static void leaveStaleError() throws Exception {
        SSL.clearError();
        failAndLeaveError();
        assumeTrue(SSL.getLastErrorNumber() != 0, "No error was left in the error queue");
        SSL.clearError();
        failAndLeaveError();
    }

    private static void failAndLeaveError() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
        long corruptBio = ParseX509ChainTest.toBio(CORRUPT_CERT);
        try {
            // Documented to leave the reason in the error queue (only supported by BoringSSL and AWS-LC).
            SSLContext.setVerifyAlgorithmPrefs(ctx, new int[] { ECDSA_SECP256R1_SHA256, 0xFFFF });
            // Returns false and leaves the reason in the error queue, for all native libraries.
            SSLContext.setCACertificateBio(ctx, corruptBio);
        } finally {
            SSL.freeBIO(corruptBio);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testParseKeyMaterialWithStaleError() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
        long ssl = SSL.newSSL(ctx, true);
        long certBio = ParseX509ChainTest.toBio(ParseX509ChainTest.CERT);
        long keyBio = ParseX509ChainTest.toBio(ParseX509ChainTest.KEY);
        long chain = 0;
        long key = 0;
        try {
            leaveStaleError();

            chain = SSL.parseX509Chain(certBio);
            assertNotEquals(0, chain);
            key = SSL.parsePrivateKey(keyBio, null);
            assertNotEquals(0, key);
            SSL.setKeyMaterial(ssl, chain, key);
        } finally {
            SSL.freeX509Chain(chain);
            SSL.freePrivateKey(key);
            SSL.freeBIO(certBio);
            SSL.freeBIO(keyBio);
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testSetCACertificateBioWithStaleError() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
        long certBio = ParseX509ChainTest.toBio(ParseX509ChainTest.CERT);
        try {
            leaveStaleError();

            assertTrue(SSLContext.setCACertificateBio(ctx, certBio));
            assertEquals(0, SSL.getLastErrorNumber());
        } finally {
            SSL.freeBIO(certBio);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testSetCipherSuitesFailureClearsErrorQueue() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            // Leave a stale error as well, so it is checked that all errors are removed and not just the one that
            // was used for the message of the exception.
            leaveStaleError();
            assertThrows(Exception.class, () -> SSL.setCipherSuites(ssl, "garbage", false));
            assertEquals(0, SSL.getLastErrorNumber());

            leaveStaleError();
            assertThrows(Exception.class, () -> SSLContext.setCipherSuite(ctx, "garbage", false));
            assertEquals(0, SSL.getLastErrorNumber());
        } finally {
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }
}
