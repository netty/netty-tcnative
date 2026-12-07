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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class PrivateKeyMethodTest extends AbstractNativeTest {

    // self-signed P-256 certificate for CN=localhost, valid until 2126
    private static final String EC_CERT = "-----BEGIN CERTIFICATE-----\n"
            + "MIIBXTCCAQSgAwIBAgIUTY1mRVorCsMLaKhSYM6EXQkZ9skwCgYIKoZIzj0EAwIw\n"
            + "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwNzA0NDc1NFoYDzIxMjYxMTEz\n"
            + "MDQ0NzU0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
            + "PQMBBwNCAASTCjKfzXIu0Jr7XDyJbmQsjm4/YvdQqE6LswzUA4mlNvp5ntTdQDOL\n"
            + "HMGUemm+11incsTTeqmcFvMTWh9GR549ozIwMDAdBgNVHQ4EFgQUa8//JHRfF5cH\n"
            + "QLIZcFynhtAHEmUwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAc\n"
            + "mbc72iZhBmEXtbgTlgMuZaFuJwrR3RIzDAn65xC17gIgJpwg/79kWnYunOA+aPvd\n"
            + "Sd7LKdvATiBQjIhw5TZrATo=\n"
            + "-----END CERTIFICATE-----\n";

    private static final String EC_KEY = "-----BEGIN PRIVATE KEY-----\n"
            + "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAPXnZheSkQGYvW85\n"
            + "PsuIrv+Ln/h3XEbjmehXW1kf8PmhRANCAASTCjKfzXIu0Jr7XDyJbmQsjm4/YvdQ\n"
            + "qE6LswzUA4mlNvp5ntTdQDOLHMGUemm+11incsTTeqmcFvMTWh9GR549\n"
            + "-----END PRIVATE KEY-----\n";

    // self-signed RSA certificate for CN=localhost, valid until 2126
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

    // RSA key exchange uses decrypt and only exists before TLSv1.3
    private static final String RSA_KEY_EXCHANGE_CIPHER = "AES128-GCM-SHA256";

    private static final int BUFFER_SIZE = 64 * 1024;

    @Test
    public void testSignTls12WithoutTasks() throws Exception {
        testSign(false, SSL.SSL_PROTOCOL_TLSV1_2);
    }

    @Test
    public void testSignTls13WithoutTasks() throws Exception {
        testSign(false, SSL.SSL_PROTOCOL_TLSV1_3);
    }

    @Test
    public void testSignWithTasks() throws Exception {
        testSign(true, SSL.SSL_PROTOCOL_TLSV1_3);
    }

    private void testSign(boolean useTasks, int protocol) throws Exception {
        KeyMethod method = new KeyMethod(parseKey(EC_KEY, "EC"));
        handshake(method, useTasks, protocol, EC_CERT, null);
        assertEquals(1, method.signCalls);
    }

    @Test
    public void testDecryptWithoutTasks() throws Exception {
        testDecrypt(false);
    }

    @Test
    public void testDecryptWithTasks() throws Exception {
        testDecrypt(true);
    }

    private void testDecrypt(boolean useTasks) throws Exception {
        KeyMethod method = new KeyMethod(parseKey(RSA_KEY, "RSA"));
        handshake(method, useTasks, SSL.SSL_PROTOCOL_TLSV1_2, RSA_CERT, RSA_KEY_EXCHANGE_CIPHER);
        assertEquals(1, method.decryptCalls);
    }

    @Test
    public void testFailedSignWithoutTasksFailsHandshake() throws Exception {
        KeyMethod method = new KeyMethod(null) {
            @Override
            public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
                resultCallback.onError(ssl, new IllegalStateException("expected"));
            }
        };
        assertSignFails(method);
    }

    @Test
    public void testSignExceptionWithoutTasksFailsHandshake() throws Exception {
        KeyMethod method = new KeyMethod(null) {
            @Override
            public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
                throw new IllegalStateException("expected");
            }
        };
        assertSignFails(method);
    }

    @Test
    public void testIncompleteSignWithoutTasksFailsHandshake() throws Exception {
        KeyMethod method = new KeyMethod(null);
        assertSignFails(method);
        assertEquals(1, method.signCalls);
        method.pendingCallback.onSuccess(method.pendingSsl, new byte[1]);
    }

    private void assertSignFails(KeyMethod method) throws Exception {
        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> handshake(method, false, SSL.SSL_PROTOCOL_TLSV1_3, EC_CERT, null));
        assertTrue(exception.getMessage().contains("PRIVATE_KEY_OPERATION_FAILED"), exception.getMessage());
    }

    private void handshake(AsyncSSLPrivateKeyMethod method, boolean useTasks, int protocol,
                           String cert, String cipher) throws Exception {
        long serverCtx = SSLContext.make(protocol, SSL.SSL_MODE_SERVER);
        long clientCtx = SSLContext.make(protocol, SSL.SSL_MODE_CLIENT);
        try {
            SSLContext.setUseTasks(serverCtx, useTasks);
            SSLContext.setPrivateKeyMethod(serverCtx, method);
            SSLContext.setVerify(clientCtx, SSL.SSL_CVERIFY_NONE, 10);
            // BoringSSL always invokes the verifier for this self-signed test certificate
            SSLContext.setCertVerifyCallback(clientCtx, new CertificateVerifier() {
                @Override
                public int verify(long ssl, byte[][] x509, String authAlgorithm) {
                    return CertificateVerifier.X509_V_OK;
                }
            });

            if (protocol == SSL.SSL_PROTOCOL_TLSV1_2) {
                SSLContext.setOptions(serverCtx, SSL.SSL_OP_NO_TLSv1_3);
                SSLContext.setOptions(clientCtx, SSL.SSL_OP_NO_TLSv1_3);
            }

            if (cipher != null) {
                SSLContext.setCipherSuite(serverCtx, cipher, false);
                SSLContext.setCipherSuite(clientCtx, cipher, false);
            }

            long chain = parseX509Chain(cert);
            try {
                long client = SSL.newSSL(clientCtx, false);
                long server = SSL.newSSL(serverCtx, true);
                try {
                    long clientBio = SSL.bioNewByteBuffer(client, BUFFER_SIZE);
                    long serverBio = SSL.bioNewByteBuffer(server, BUFFER_SIZE);
                    // leave the private key unset so BoringSSL calls the key method
                    SSL.setKeyMaterial(server, chain, 0);

                    ByteBuffer clientToServer = emptyBuffer();
                    ByteBuffer serverToClient = emptyBuffer();
                    boolean clientDone = false;
                    boolean serverDone = false;

                    for (int i = 0; i < 20 && !(clientDone && serverDone); i++) {
                        clientDone = doHandshake(client, clientBio, serverToClient, false);
                        clientToServer = append(clientToServer, flush(clientBio));
                        serverDone = doHandshake(server, serverBio, clientToServer, useTasks);
                        serverToClient = append(serverToClient, flush(serverBio));
                    }

                    assertTrue(clientDone, "Client handshake did not complete");
                    assertTrue(serverDone, "Server handshake did not complete");
                    assertEquals(protocol == SSL.SSL_PROTOCOL_TLSV1_2 ? "TLSv1.2" : "TLSv1.3",
                            SSL.getVersion(server));
                } finally {
                    SSL.freeSSL(client);
                    SSL.freeSSL(server);
                }
            } finally {
                SSL.freeX509Chain(chain);
            }
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    private long parseX509Chain(String pem) throws Exception {
        byte[] bytes = pem.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer buffer = ByteBuffer.allocateDirect(bytes.length);
        buffer.put(bytes);
        long bio = SSL.newMemBIO();
        try {
            assertEquals(bytes.length, SSL.bioWrite(bio, Buffer.address(buffer), bytes.length));
            return SSL.parseX509Chain(bio);
        } finally {
            SSL.freeBIO(bio);
        }
    }

    private PrivateKey parseKey(String pem, String algorithm) throws Exception {
        String base64 = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "");
        byte[] der = Base64.getMimeDecoder().decode(base64);
        return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /**
     * Feeds all readable bytes of {@code in} to the {@code SSL} and advances the handshake.
     */
    private boolean doHandshake(long ssl, long bio, ByteBuffer in, boolean useTasks) {
        int length = in.remaining();
        SSL.bioSetByteBuffer(bio, Buffer.address(in) + in.position(), length, false);
        int result = SSL.doHandshake(ssl);
        in.position(in.position() + length - SSL.bioLengthByteBuffer(bio));
        SSL.bioClearByteBuffer(bio);

        if (result == 1) {
            return true;
        }

        int error = SSL.getError(ssl, result);

        if (error == SSL.SSL_ERROR_WANT_PRIVATE_KEY_OPERATION) {
            assertTrue(useTasks, "Private key task produced while tasks are disabled");
            Runnable task = SSL.getTask(ssl);
            assertNotNull(task);
            task.run();
        } else if (error != SSL.SSL_ERROR_WANT_READ && error != SSL.SSL_ERROR_WANT_WRITE) {
            throw new IllegalStateException("Handshake failed: " + SSL.getLastError());
        }

        return false;
    }

    /**
     * Returns the bytes the {@code SSL} wrote during the handshake.
     */
    private ByteBuffer flush(long bio) {
        ByteBuffer out = ByteBuffer.allocateDirect(BUFFER_SIZE);
        SSL.bioSetByteBuffer(bio, Buffer.address(out), out.capacity(), true);
        int written = SSL.bioFlushByteBuffer(bio);
        SSL.bioClearByteBuffer(bio);
        out.limit(written);
        return out;
    }

    private ByteBuffer append(ByteBuffer remaining, ByteBuffer data) {
        // an empty direct buffer may have address 0, which bioSetByteBuffer rejects
        ByteBuffer buffer = ByteBuffer.allocateDirect(Math.max(1, remaining.remaining() + data.remaining()));
        buffer.put(remaining).put(data).flip();
        return buffer;
    }

    private ByteBuffer emptyBuffer() {
        ByteBuffer buffer = ByteBuffer.allocateDirect(1);
        buffer.limit(0);
        return buffer;
    }

    /**
     * Signs with ECDSA and decrypts with raw RSA. A {@code null} key leaves signing incomplete.
     */
    private static class KeyMethod implements AsyncSSLPrivateKeyMethod {
        private final PrivateKey key;
        int signCalls;
        int decryptCalls;
        long pendingSsl;
        ResultCallback<byte[]> pendingCallback;

        KeyMethod(PrivateKey key) {
            this.key = key;
        }

        @Override
        public void sign(long ssl, int signatureAlgorithm, byte[] input, ResultCallback<byte[]> resultCallback) {
            this.signCalls++;

            if (this.key == null) {
                this.pendingSsl = ssl;
                this.pendingCallback = resultCallback;
                return;
            }

            try {
                Signature signature = Signature.getInstance("SHA256withECDSA");
                signature.initSign(this.key);
                signature.update(input);
                resultCallback.onSuccess(ssl, signature.sign());
            } catch (Exception e) {
                resultCallback.onError(ssl, e);
            }
        }

        @Override
        public void decrypt(long ssl, byte[] input, ResultCallback<byte[]> resultCallback) {
            this.decryptCalls++;

            try {
                Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, this.key);
                resultCallback.onSuccess(ssl, cipher.doFinal(input));
            } catch (Exception e) {
                resultCallback.onError(ssl, e);
            }
        }
    }
}
