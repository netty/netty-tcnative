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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SSLContextArgumentsTest extends AbstractNativeTest {

    // SSL_MAX_SID_CTX_LENGTH
    private static final int MAX_SID_CTX_LENGTH = 32;

    private long ctx;

    @BeforeEach
    public void setUp() throws Exception {
        ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
    }

    @AfterEach
    public void tearDown() {
        SSLContext.free(ctx);
    }

    @Test
    public void testNegativeNumTicketsRejected() {
        for (final int tickets : new int[] { -1, Integer.MIN_VALUE }) {
            assertThrows(IllegalArgumentException.class, () -> SSLContext.setNumTickets(ctx, tickets));
        }
    }

    @Test
    public void testNumTickets() {
        for (int tickets : new int[] { 0, 1, 2, 16, Integer.MAX_VALUE }) {
            // BoringSSL caps the number of tickets itself, but netty-tcnative does not expose it for BoringSSL yet.
            assertFalse(SSLContext.setNumTickets(ctx, tickets));
        }
    }

    @Test
    public void testSessionIdContext() {
        for (int length : new int[] { 0, 1, MAX_SID_CTX_LENGTH }) {
            assertTrue(SSLContext.setSessionIdContext(ctx, new byte[length]), "length " + length);
        }
    }

    @Test
    public void testSessionIdContextTooLong() {
        for (int length : new int[] { MAX_SID_CTX_LENGTH + 1, 1024 }) {
            assertFalse(SSLContext.setSessionIdContext(ctx, new byte[length]), "length " + length);
            // The context must still be usable after a rejected value.
            assertTrue(SSLContext.setSessionIdContext(ctx, new byte[MAX_SID_CTX_LENGTH]));
        }
    }

    @Test
    public void testNullSessionIdContext() {
        assertThrows(NullPointerException.class, () -> SSLContext.setSessionIdContext(ctx, null));
    }
}
