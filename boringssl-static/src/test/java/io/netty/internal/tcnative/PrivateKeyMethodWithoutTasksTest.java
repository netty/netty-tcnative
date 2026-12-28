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

import javax.crypto.Cipher;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs handshakes in which the server uses a private key method while tasks are disabled, so the native code needs
 * to run the {@link AsyncSSLPrivateKeyMethod} on the thread that drives the handshake.
 */
public class PrivateKeyMethodWithoutTasksTest extends AbstractNativeTest {

    // Self-signed certificate for CN=localhost, valid until 2126.
    private static final String RSA_CERT = "-----BEGIN CERTIFICATE-----\n"
            + "MIIDCzCCAfOgAwIBAgIUJWpRnT7xrBRXt5NcmJZTXVwC6YQwDQYJKoZIhvcNAQEL\n"
            + "BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTAyMTE5MTgxMloYDzIxMjYw\n"
            + "OTI3MTkxODEyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB\n"
            + "AQUAA4IBDwAwggEKAoIBAQC7KJ5dHrVOaK1Cb7Joo5O6pECdh7uRoeQmZ5TFMfMZ\n"
            + "bAxzrul3LFFlrRS88zYDkqaUdPWulR3bUmMhnsjzbtbHNqXAE3uTGrG40SADLLWs\n"
            + "mbziOXmg6FeEHngL8yGVmX+lTIfT6EGhtIQHy+1DsXZdAGeYwsGDodP0gp/E8SoT\n"
            + "j4b2rY7TXHe5EVf365EE6dOdfitg4fKCvX6AffQui6060QxKcCY3X1OUKWQT5d4m\n"
            + "ImnyTWZVceBTMS50PFFj0vCG/MBXrM1zfRzMexfdeDjBL2vUSSKm6fcGIQOnw8rH\n"
            + "uYNAbiYeV83t0ouxlyyHOrUK+T/XnTzULECy3kkh+o9fAgMBAAGjUzBRMB0GA1Ud\n"
            + "DgQWBBSqOyhNqmRoIsCoAow9NHXTV8WNXzAfBgNVHSMEGDAWgBSqOyhNqmRoIsCo\n"
            + "Aow9NHXTV8WNXzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAk\n"
            + "WG2yi4qNLHFoFvqwVX0a/w7t4HN/YXToaYsENIClqh5cCYH0RNH63lhyKTIAgc9d\n"
            + "v8j0HhMjnq0dXNlaHsW2NsxBG8ymza1mQ1iy0JXp2FwsmR5/4TYLQyoNizOvTcWG\n"
            + "Fa4yQdqZzOHTewdk9KIcJ/xQIF+dAEXN9/73gZmCjZlTKX63mi98RMQG5iGhyfaj\n"
            + "pu3r3Zwvcij4aEP+68OjK2QEMzi9Xqu3JQlEPdn7G6TgJYr2E2lxNFUV7HLLb2z/\n"
            + "PQThc+oA7pY3pU20ulnc2lGRDmOpzTte5CpeqnyXj84eCMQpSIU81s7ORMabNWGE\n"
            + "4plNfw7rB7n3hyYkXo3K\n"
            + "-----END CERTIFICATE-----\n";

    private static final String RSA_KEY = "-----BEGIN PRIVATE KEY-----\n"
            + "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7KJ5dHrVOaK1C\n"
            + "b7Joo5O6pECdh7uRoeQmZ5TFMfMZbAxzrul3LFFlrRS88zYDkqaUdPWulR3bUmMh\n"
            + "nsjzbtbHNqXAE3uTGrG40SADLLWsmbziOXmg6FeEHngL8yGVmX+lTIfT6EGhtIQH\n"
            + "y+1DsXZdAGeYwsGDodP0gp/E8SoTj4b2rY7TXHe5EVf365EE6dOdfitg4fKCvX6A\n"
            + "ffQui6060QxKcCY3X1OUKWQT5d4mImnyTWZVceBTMS50PFFj0vCG/MBXrM1zfRzM\n"
            + "exfdeDjBL2vUSSKm6fcGIQOnw8rHuYNAbiYeV83t0ouxlyyHOrUK+T/XnTzULECy\n"
            + "3kkh+o9fAgMBAAECggEAGBx8gmyhWO+dWpC/QEHKl2HvvRuua22a0ePIQ7tSoTTN\n"
            + "Sd3/z82S0vGAWXNPwxgSg8+pkws85HNxt/QX2VyvKMz+f4dDBUmMGc4/PIl3Ajxw\n"
            + "HAjhhXxJQgkW2BtDeV1kF2yLlx41zlpOJB7+exkSsZqKviBhA89GWhq18I5NKGW9\n"
            + "qeyVGAzwqXNeLvV6xVdqF01zFdZgp6EqTVVMoaDFrI4hM2CPiAjaUhp/oqYARMrN\n"
            + "Zb5DLhs1PmwsQMG8rU5XtgzXMCd2z0zDMzWnNMxz9QCYunDqm+yJQbZDvtttfy9t\n"
            + "ZwZKLsj1YgrA8XheIsKISJRi+CHdja5hqyavwLe98QKBgQDqhA4S17Z58arkJwLZ\n"
            + "0tuDdG9l/7CXV2Ojx+cXqTPeGgUdVj0Lnx7pBFPN0hROxhEHE4M1rNZNOMhx6Dl+\n"
            + "tXZvL+WyJkCYrZ8bYDTHzYMnEvCgYJ2OLk5+GMz/uchwbKvhmP3fAykWg1yOYH/M\n"
            + "RslixVZSQ35kVc7aGOi55bpqVwKBgQDMTe1ZGD10DJd+Fb90+t25zqeL8WpnwJim\n"
            + "tJlZSzxcBQ8SSvSGL5JseTCmFIezX15OBfHKpc5xTnUlywxzryYrZg1I7MlacFB7\n"
            + "fvy2DGPHQliyb5Zx2XK3KyMIeVyz74HNuiAp2BuzO0b+EWhn0/6dpYV4QEH3hpV0\n"
            + "I4PEjsTuOQKBgDaWjIwYSDJ0bXn0FrbLXStpM/EDJoDj556dDo60ZQ1i8yPUChul\n"
            + "a1WEG1nCd9WqRxZllVouJCgPeqEBFDkJVkslVAs22jxv1aRSrZaAoPG8d+Rs+N+6\n"
            + "qayyay1velepBA1cRmPd4XeLFkVR8w2CwKfMFX7KlSYXzzF3MNzsu4q7AoGBAJJu\n"
            + "5EiwjBNqlwaDFfgFevibexFd1pNIwuDxntwWhcu6wIOu/7ZR0JQ5BLp1CpJxL4mi\n"
            + "zxwdXWtu/Z45+9HK3wPKIIl9VhChYb4yVXUySi3eiu5R9rXhUkyg+XowalZ5u0K2\n"
            + "PilfwPLk8MxXs8p/cwaRRanb/KwqZWKZte8jGVlZAoGBAJ771RDYjiqW8xnRbFTz\n"
            + "rxCibirm6nkOYDCjxOXrdIMyAnGyfG3Z/q3btUQY4f13bldh01uEDO3MtRuGuqd2\n"
            + "LGeSAlLG6D9M/zHI+Rz/aQYC0quTZt4IkcWSPyuumwZrtv5stK4/soScqSIROoXR\n"
            + "xc21WTP7JcKLERB6iFiL9upH\n"
            + "-----END PRIVATE KEY-----\n";

    private static final int BUFFER_SIZE = 64 * 1024;

    @Test
    public void testSign() throws Exception {
        CountingKeyMethod keyMethod = new CountingKeyMethod();
        assertEquals("TLSv1.2", handshake(keyMethod, "ECDHE-RSA-AES128-GCM-SHA256"));
        assertNull(keyMethod.failure.get());
        assertEquals(1, keyMethod.signs.get());
        assertEquals(0, keyMethod.decrypts.get());
    }

    @Test
    public void testDecrypt() throws Exception {
        CountingKeyMethod keyMethod = new CountingKeyMethod();
        // RSA key exchange, so the server needs to decrypt the premaster secret.
        assertEquals("TLSv1.2", handshake(keyMethod, "AES128-GCM-SHA256"));
        assertNull(keyMethod.failure.get());
        assertEquals(0, keyMethod.signs.get());
        assertEquals(1, keyMethod.decrypts.get());
    }

    @Test
    public void testSynchronousKeyMethod() throws Exception {
        final CountingKeyMethod delegate = new CountingKeyMethod();
        // SSLContext.setPrivateKeyMethod(long, SSLPrivateKeyMethod) wraps the method in an AsyncSSLPrivateKeyMethod.
        SSLPrivateKeyMethod keyMethod = new SSLPrivateKeyMethod() {
            @Override
            public byte[] sign(long ssl, int signatureAlgorithm, byte[] input) throws Exception {
                delegate.signs.incrementAndGet();
                return delegate.sign(signatureAlgorithm, input);
            }

            @Override
            public byte[] decrypt(long ssl, byte[] input) throws Exception {
                delegate.decrypts.incrementAndGet();
                return delegate.decrypt(input);
            }
        };
        long serverCtx = newServerContext();
        SSLContext.setPrivateKeyMethod(serverCtx, keyMethod);
        try {
            assertEquals("TLSv1.2", handshake(serverCtx, "ECDHE-RSA-AES128-GCM-SHA256"));
            assertEquals("TLSv1.2", handshake(serverCtx, "AES128-GCM-SHA256"));
            assertEquals(1, delegate.signs.get());
            assertEquals(1, delegate.decrypts.get());
        } finally {
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testKeyMethodThatThrows() throws Exception {
        AsyncSSLPrivateKeyMethod keyMethod = new AsyncSSLPrivateKeyMethod() {
            @Override
            public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
                throw new IllegalStateException("expected");
            }

            @Override
            public void decrypt(long ssl, byte[] input, ResultCallback<byte[]> resultCallback) {
                throw new IllegalStateException("expected");
            }
        };
        assertThat(handshake(keyMethod, "ECDHE-RSA-AES128-GCM-SHA256")).contains("PRIVATE_KEY_OPERATION_FAILED");
        assertThat(handshake(keyMethod, "AES128-GCM-SHA256")).contains("PRIVATE_KEY_OPERATION_FAILED");
    }

    @Test
    public void testKeyMethodThatFails() throws Exception {
        AsyncSSLPrivateKeyMethod keyMethod = new AsyncSSLPrivateKeyMethod() {
            @Override
            public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
                resultCallback.onError(ssl, new IllegalStateException("expected"));
            }

            @Override
            public void decrypt(long ssl, byte[] input, ResultCallback<byte[]> resultCallback) {
                resultCallback.onError(ssl, new IllegalStateException("expected"));
            }
        };
        assertThat(handshake(keyMethod, "ECDHE-RSA-AES128-GCM-SHA256")).contains("PRIVATE_KEY_OPERATION_FAILED");
        assertThat(handshake(keyMethod, "AES128-GCM-SHA256")).contains("PRIVATE_KEY_OPERATION_FAILED");
    }

    @Test
    public void testKeyMethodThatCompletesLater() throws Exception {
        final AtomicReference<Runnable> pending = new AtomicReference<Runnable>();
        AsyncSSLPrivateKeyMethod keyMethod = new AsyncSSLPrivateKeyMethod() {
            @Override
            public void sign(final long ssl, int signatureAlgorithm, byte[] input,
                             final ResultCallback<byte[]> resultCallback) {
                pending.set(new Runnable() {
                    @Override
                    public void run() {
                        resultCallback.onSuccess(ssl, new byte[256]);
                    }
                });
            }

            @Override
            public void decrypt(long ssl, byte[] input, ResultCallback<byte[]> resultCallback) {
                throw new UnsupportedOperationException();
            }
        };
        // Without tasks the native code can not wait for the result, so the operation fails.
        assertThat(handshake(keyMethod, "ECDHE-RSA-AES128-GCM-SHA256")).contains("PRIVATE_KEY_OPERATION_FAILED");
        // Completing it afterwards must not have any effect.
        pending.get().run();
    }

    private static String handshake(AsyncSSLPrivateKeyMethod keyMethod, String cipher) throws Exception {
        long serverCtx = newServerContext();
        SSLContext.setPrivateKeyMethod(serverCtx, keyMethod);
        try {
            return handshake(serverCtx, cipher);
        } finally {
            SSLContext.free(serverCtx);
        }
    }

    private static String handshake(long serverCtx, String cipher) throws Exception {
        long clientCtx = newClientContext(cipher);
        try {
            // TLSv1.2 only, which is needed to use RSA key exchange.
            return handshake(clientCtx, serverCtx, true);
        } finally {
            SSLContext.free(clientCtx);
        }
    }

    private static long newServerContext() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
        SSLContext.setUseTasks(ctx, false);
        return ctx;
    }

    private static long newClientContext(String cipher) throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        if (cipher != null) {
            assertTrue(SSLContext.setCipherSuite(ctx, cipher, false));
        }
        SSLContext.setVerify(ctx, SSL.SSL_CVERIFY_NONE, 10);
        // Trust the self-signed certificate (required by BoringSSL, which always uses the verifier).
        SSLContext.setCertVerifyCallback(ctx, new CertificateVerifier() {
            @Override
            public int verify(long ssl, byte[][] x509, String authAlgorithm) {
                return X509_V_OK;
            }
        });
        return ctx;
    }

    private static PrivateKey privateKey() throws Exception {
        String base64 = RSA_KEY.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("\n", "");
        return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }

    /**
     * Signs and decrypts with the JDK, so the result can only be correct if the native code copied all bytes.
     */
    private static final class CountingKeyMethod implements AsyncSSLPrivateKeyMethod {
        final AtomicInteger signs = new AtomicInteger();
        final AtomicInteger decrypts = new AtomicInteger();
        final AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        private final PrivateKey key;

        CountingKeyMethod() throws Exception {
            key = privateKey();
        }

        @Override
        public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
            signs.incrementAndGet();
            try {
                resultCallback.onSuccess(ssl, sign(signatureAlgorithm, input));
            } catch (Throwable cause) {
                failure.compareAndSet(null, cause);
                resultCallback.onError(ssl, cause);
            }
        }

        byte[] sign(int signatureAlgorithm, byte[] input) throws Exception {
            Signature signature;
            if (signatureAlgorithm == SSL_SIGN_RSA_PKCS1_SHA256) {
                signature = Signature.getInstance("SHA256withRSA");
            } else if (signatureAlgorithm == SSL_SIGN_RSA_PSS_RSAE_SHA256) {
                signature = Signature.getInstance("RSASSA-PSS");
                signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            } else {
                throw new IllegalArgumentException("Unexpected signature algorithm: " + signatureAlgorithm);
            }
            signature.initSign(key);
            signature.update(input);
            return signature.sign();
        }

        @Override
        public void decrypt(long ssl, byte[] input, ResultCallback<byte[]> resultCallback) {
            decrypts.incrementAndGet();
            try {
                resultCallback.onSuccess(ssl, decrypt(input));
            } catch (Throwable cause) {
                failure.compareAndSet(null, cause);
                resultCallback.onError(ssl, cause);
            }
        }

        byte[] decrypt(byte[] input) throws Exception {
            // BoringSSL removes the padding itself.
            Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key);
            return cipher.doFinal(input);
        }
    }

    /**
     * Runs a handshake between a client and a server in memory. The server has no private key, so all operations
     * that need it go through the {@link AsyncSSLPrivateKeyMethod} of its context.
     *
     * @param tls12 {@code true} if the client should only offer TLSv1.2, which is needed to use RSA key exchange.
     * @return the negotiated protocol, or {@code "failed: <error>"} if the handshake failed.
     */
    private static String handshake(long clientCtx, long serverCtx, boolean tls12) throws Exception {
        long client = SSL.newSSL(clientCtx, false);
        long server = SSL.newSSL(serverCtx, true);
        try {
            if (tls12) {
                SSL.setOptions(client, SSL.SSL_OP_NO_TLSv1_3);
            }
            long clientBio = SSL.bioNewByteBuffer(client, BUFFER_SIZE);
            long serverBio = SSL.bioNewByteBuffer(server, BUFFER_SIZE);
            setCertificateOnly(server);

            ByteBuffer clientToServer = emptyBuffer();
            ByteBuffer serverToClient = emptyBuffer();
            for (int i = 0; i < 10; i++) {
                int clientState = doHandshake(client, clientBio, serverToClient);
                if (clientState < 0) {
                    return "failed: " + SSL.getLastError();
                }
                clientToServer = append(clientToServer, flush(clientBio));
                int serverState = doHandshake(server, serverBio, clientToServer);
                if (serverState < 0) {
                    return "failed: " + SSL.getLastError();
                }
                serverToClient = append(serverToClient, flush(serverBio));
                if (clientState == 1 && serverState == 1) {
                    return SSL.getVersion(client);
                }
            }
            return "failed: handshake did not complete";
        } finally {
            // A failed handshake leaves errors behind, which would make a later handshake of this thread fail.
            SSL.clearError();
            SSL.freeSSL(client);
            SSL.freeSSL(server);
        }
    }

    private static void setCertificateOnly(long ssl) throws Exception {
        long certBio = toBio(RSA_CERT);
        long chain = 0;
        try {
            chain = SSL.parseX509Chain(certBio);
            // No key, so BoringSSL uses the private key method.
            SSL.setKeyMaterial(ssl, chain, 0);
        } finally {
            SSL.freeX509Chain(chain);
            SSL.freeBIO(certBio);
        }
    }

    private static long toBio(String pem) throws Exception {
        byte[] bytes = pem.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer buffer = ByteBuffer.allocateDirect(bytes.length);
        buffer.put(bytes);
        long bio = SSL.newMemBIO();
        assertEquals(bytes.length, SSL.bioWrite(bio, Buffer.address(buffer), bytes.length));
        return bio;
    }

    /**
     * Feeds all readable bytes of {@code in} to the {@code SSL} and advances the handshake.
     *
     * @return 1 if the handshake completed, 0 if it needs more data and -1 if it failed.
     */
    private static int doHandshake(long ssl, long bio, ByteBuffer in) {
        int length = in.remaining();
        SSL.bioSetByteBuffer(bio, Buffer.address(in) + in.position(), length, false);
        try {
            int result = SSL.doHandshake(ssl);
            if (result == 1) {
                return 1;
            }
            int error = SSL.getError(ssl, result);
            return error == SSL.SSL_ERROR_WANT_READ || error == SSL.SSL_ERROR_WANT_WRITE ? 0 : -1;
        } finally {
            in.position(in.position() + length - SSL.bioLengthByteBuffer(bio));
            SSL.bioClearByteBuffer(bio);
        }
    }

    /**
     * Returns the bytes the {@code SSL} wrote during the handshake.
     */
    private static ByteBuffer flush(long bio) {
        ByteBuffer out = ByteBuffer.allocateDirect(BUFFER_SIZE);
        SSL.bioSetByteBuffer(bio, Buffer.address(out), out.capacity(), true);
        int written = SSL.bioFlushByteBuffer(bio);
        SSL.bioClearByteBuffer(bio);
        out.limit(written);
        return out;
    }

    private static ByteBuffer append(ByteBuffer remaining, ByteBuffer data) {
        // Never allocate an empty buffer, its address may be 0 which is rejected by bioSetByteBuffer.
        ByteBuffer buffer = ByteBuffer.allocateDirect(Math.max(1, remaining.remaining() + data.remaining()));
        buffer.put(remaining).put(data).flip();
        return buffer;
    }

    private static ByteBuffer emptyBuffer() {
        ByteBuffer buffer = ByteBuffer.allocateDirect(1);
        buffer.limit(0);
        return buffer;
    }
}
