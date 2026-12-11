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

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class SSLTaskTest {

    /**
     * The native code polls {@code complete} and only then reads the result of a task, which may have been written by
     * another thread. These fields have to stay volatile so the result is visible once the flag is, and they have to
     * keep their names because the native code looks them up by name.
     */
    @Test
    public void testFieldsReadByNativeCodeAreVolatile() throws Exception {
        assertVolatile(SSLTask.class, "returnValue");
        assertVolatile(SSLTask.class, "complete");
        assertVolatile(SSLPrivateKeyMethodTask.class, "resultBytes");
    }

    private static void assertVolatile(Class<?> clazz, String name) throws NoSuchFieldException {
        Field field = clazz.getDeclaredField(name);
        assertTrue(Modifier.isVolatile(field.getModifiers()),
                clazz.getSimpleName() + '.' + name + " is read via JNI from another thread and must be volatile");
    }
}
