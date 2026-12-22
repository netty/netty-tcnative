/*
 * Copyright 2025 The Netty Project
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

#include <jni.h>
#include <stdint.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/err.h>


#include "tcn.h"
#include "ssl_private.h"
#include "sslcredential.h"

#define SSLCREDENTIAL_CLASSNAME "io/netty/internal/tcnative/SSLCredential"

// Helper functions
#ifdef OPENSSL_IS_BORINGSSL
static void throw_openssl_error(JNIEnv* env, const char* msg) {
    unsigned long err = ERR_get_error();
    char err_buf[ERR_LEN] = {0};
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    // The error is reported via the exception, don't leave it (or others) in the error queue.
    ERR_clear_error();
    tcn_Throw(env, "%s: %s", msg, err_buf);
}

// Creates a CRYPTO_BUFFER with the content of the given (non-empty) byte[]. The content is copied directly into the
// CRYPTO_BUFFER, GetByteArrayElements(...) would hand out a temporary copy that we would then need to copy again.
// Returns NULL and leaves an exception pending if this fails.
static CRYPTO_BUFFER* new_crypto_buffer(JNIEnv* env, jbyteArray array, jsize len) {
    uint8_t* data = NULL;
    CRYPTO_BUFFER* buffer = CRYPTO_BUFFER_alloc(&data, len);
    if (buffer == NULL) {
        ERR_clear_error();
        tcn_throwOutOfMemoryError(env, "CRYPTO_BUFFER_alloc failed");
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, array, 0, len, (jbyte*) data);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        CRYPTO_BUFFER_free(buffer);
        return NULL;
    }
    return buffer;
}
#endif



// Core SSL_CREDENTIAL functions
TCN_IMPLEMENT_CALL(jlong, SSLCredential, newX509)(TCN_STDARGS) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* cred = SSL_CREDENTIAL_new_x509();
    TCN_CHECK_NULL(cred, credential, 0);
    return (jlong)(intptr_t)cred;
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
    return 0;
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, upRef)(TCN_STDARGS, jlong cred) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    SSL_CREDENTIAL_up_ref(c);
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, free)(TCN_STDARGS, jlong cred) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    if (c != NULL) {
        SSL_CREDENTIAL_free(c);
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

// SSL_CREDENTIAL configuration methods
TCN_IMPLEMENT_CALL(void, SSLCredential, setPrivateKey)(TCN_STDARGS, jlong cred, jlong key) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    EVP_PKEY* pkey = (EVP_PKEY*)(intptr_t)key;
    
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(pkey, privateKey, /* void */);

    if (SSL_CREDENTIAL_set1_private_key(c, pkey) == 0) {
        throw_openssl_error(e, "Failed to set private key");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setCertChain)(TCN_STDARGS, jlong cred, jlong certChainStack) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);

    STACK_OF(CRYPTO_BUFFER)* stack = (STACK_OF(CRYPTO_BUFFER)*)(intptr_t)certChainStack;
    TCN_CHECK_NULL(stack, certificateChainStack, /* void */);

    int len = sk_CRYPTO_BUFFER_num(stack);
    if (len == 0) {
        tcn_Throw(e, "Certificate chain stack is empty");
        return;
    }

    // Extract CRYPTO_BUFFER pointers from stack. Chains are short, so use the stack for them and only fall back to
    // the heap for unusually long ones.
    CRYPTO_BUFFER* stack_buffers[16];
    CRYPTO_BUFFER** cert_buffers = stack_buffers;
    if ((size_t) len > sizeof(stack_buffers) / sizeof(stack_buffers[0])) {
        cert_buffers = OPENSSL_malloc(sizeof(CRYPTO_BUFFER*) * len);
        TCN_CHECK_NULL(cert_buffers, certificateBuffers, /* void */);
    }

    for (int i = 0; i < len; i++) {
        cert_buffers[i] = sk_CRYPTO_BUFFER_value(stack, i);
    }

    int result = SSL_CREDENTIAL_set1_cert_chain(c, cert_buffers, len);
    if (cert_buffers != stack_buffers) {
        OPENSSL_free(cert_buffers);
    }

    if (result == 0) {
        throw_openssl_error(e, "Failed to set certificate chain");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setOcspResponse)(TCN_STDARGS, jlong cred, jbyteArray ocsp) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(ocsp, ocspData, /* void */);

    jsize len = (*e)->GetArrayLength(e, ocsp);
    if (len <= 0) {
        return;
    }
    CRYPTO_BUFFER* ocsp_buffer = new_crypto_buffer(e, ocsp, len);
    if (ocsp_buffer == NULL) {
        return;
    }

    int result = SSL_CREDENTIAL_set1_ocsp_response(c, ocsp_buffer);
    CRYPTO_BUFFER_free(ocsp_buffer);

    if (result == 0) {
        throw_openssl_error(e, "Failed to set OCSP response");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setSigningAlgorithmPrefs)(TCN_STDARGS, jlong cred, jintArray prefs) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(prefs, preferencesArray, /* void */);

    jsize len = (*e)->GetArrayLength(e, prefs);
    if (len <= 0) {
        return;
    }

    // Signature algorithm ids are 16 bit values, this rejects anything else instead of silently truncating it into
    // a different (but valid looking) algorithm.
    size_t native_len = 0;
    uint16_t buf[TCN_SIGNATURE_ALGORITHMS_STACK_LEN];
    uint16_t* native_prefs = tcn_new_signature_algorithms(e, prefs, buf, TCN_SIGNATURE_ALGORITHMS_STACK_LEN,
            &native_len);
    if (native_prefs == NULL) {
        // An exception is pending.
        return;
    }

    int result = SSL_CREDENTIAL_set1_signing_algorithm_prefs(c, native_prefs, native_len);

    if (native_prefs != buf) {
        OPENSSL_free(native_prefs);
    }

    if (result == 0) {
        throw_openssl_error(e, "Failed to set signing algorithm preferences");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setCertificateProperties)(TCN_STDARGS, jlong cred, jbyteArray cert_props) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(cert_props, certificateProperties, /* void */);

    jsize len = (*e)->GetArrayLength(e, cert_props);
    if (len <= 0) {
        return;
    }
    CRYPTO_BUFFER* props_buffer = new_crypto_buffer(e, cert_props, len);
    if (props_buffer == NULL) {
        return;
    }

    int result = SSL_CREDENTIAL_set1_certificate_properties(c, props_buffer);
    CRYPTO_BUFFER_free(props_buffer);

    if (result == 0) {
        throw_openssl_error(e, "Failed to set certificate properties");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setSignedCertTimestampList)(TCN_STDARGS, jlong cred, jbyteArray sct_list) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(sct_list, sctList, /* void */);

    jsize len = (*e)->GetArrayLength(e, sct_list);
    if (len <= 0) {
        return;
    }
    CRYPTO_BUFFER* sct_buffer = new_crypto_buffer(e, sct_list, len);
    if (sct_buffer == NULL) {
        return;
    }

    int result = SSL_CREDENTIAL_set1_signed_cert_timestamp_list(c, sct_buffer);
    CRYPTO_BUFFER_free(sct_buffer);

    if (result == 0) {
        throw_openssl_error(e, "Failed to set signed certificate timestamp list");
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setMustMatchIssuer)(TCN_STDARGS, jlong cred, jboolean match) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    SSL_CREDENTIAL_set_must_match_issuer(c, match == JNI_TRUE ? 1 : 0);
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

// Trust anchor configuration
TCN_IMPLEMENT_CALL(void, SSLCredential, setTrustAnchorId)(TCN_STDARGS, jlong cred, jbyteArray id) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(id, trustAnchorId, /* void */);

    jsize len = (*e)->GetArrayLength(e, id);
    if (len <= 0) {
        return;
    }
    // Trust anchor IDs are short, so use the stack for them and only fall back to the heap for unusually long ones.
    uint8_t stack_buf[256];
    uint8_t* id_data = stack_buf;
    if ((size_t) len > sizeof(stack_buf) && (id_data = OPENSSL_malloc(len)) == NULL) {
        tcn_throwOutOfMemoryError(e, "OPENSSL_malloc failed");
        return;
    }
    (*e)->GetByteArrayRegion(e, id, 0, len, (jbyte*) id_data);
    if ((*e)->ExceptionCheck(e) == JNI_TRUE) {
        if (id_data != stack_buf) {
            OPENSSL_free(id_data);
        }
        return;
    }

    int result = SSL_CREDENTIAL_set1_trust_anchor_id(c, id_data, len);
    if (id_data != stack_buf) {
        OPENSSL_free(id_data);
    }

    if (result == 0) {
        throw_openssl_error(e, "Failed to set trust anchor ID");
        return;
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

// Delegated credentials
TCN_IMPLEMENT_CALL(jlong, SSLCredential, newDelegated)(TCN_STDARGS) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* credential = SSL_CREDENTIAL_new_delegated();
    if (credential == NULL) {
        throw_openssl_error(e, "Failed to create delegated SSL_CREDENTIAL");
        return 0;
    }
    return (jlong)(intptr_t)credential;
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
    return 0;
#endif
}

TCN_IMPLEMENT_CALL(void, SSLCredential, setDelegatedCredential)(TCN_STDARGS, jlong cred, jbyteArray dc) {
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CREDENTIAL* c = (SSL_CREDENTIAL*)(intptr_t)cred;
    TCN_CHECK_NULL(c, credential, /* void */);
    TCN_CHECK_NULL(dc, delegatedCredential, /* void */);

    jsize len = (*e)->GetArrayLength(e, dc);
    if (len <= 0) {
        return;
    }
    CRYPTO_BUFFER* dc_buffer = new_crypto_buffer(e, dc, len);
    if (dc_buffer == NULL) {
        return;
    }

    int result = SSL_CREDENTIAL_set1_delegated_credential(c, dc_buffer);
    CRYPTO_BUFFER_free(dc_buffer);

    if (result == 0) {
        throw_openssl_error(e, "Failed to set delegated credential");
        return;
    }
#else
    tcn_ThrowUnsupportedOperationException(e, "SSL_CREDENTIAL API not available.");
#endif
}

// JNI Method Registration Table Begin
static const JNINativeMethod method_table[] = {
    // Core functions
    { TCN_METHOD_TABLE_ENTRY(newX509, ()J, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(upRef, (J)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(free, (J)V, SSLCredential) },
    
    // Configuration
    { TCN_METHOD_TABLE_ENTRY(setPrivateKey, (JJ)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setCertChain, (JJ)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setOcspResponse, (J[B)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setSigningAlgorithmPrefs, (J[I)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setCertificateProperties, (J[B)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setSignedCertTimestampList, (J[B)V, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setMustMatchIssuer, (JZ)V, SSLCredential) },
    
    // Trust anchor configuration
    { TCN_METHOD_TABLE_ENTRY(setTrustAnchorId, (J[B)V, SSLCredential) },
    
    // Delegated credentials
    { TCN_METHOD_TABLE_ENTRY(newDelegated, ()J, SSLCredential) },
    { TCN_METHOD_TABLE_ENTRY(setDelegatedCredential, (J[B)V, SSLCredential) }
};

static const jint method_table_size = sizeof(method_table) / sizeof(method_table[0]);

// JNI Method Registration Table End

// IMPORTANT: If you add any NETTY_JNI_UTIL_LOAD_CLASS or NETTY_JNI_UTIL_FIND_CLASS calls you also need to update
//            Library to reflect that.
jint netty_internal_tcnative_SSLCredential_JNI_OnLoad(JNIEnv* env, const char* packagePrefix) {
    if (netty_jni_util_register_natives(env,
             packagePrefix,
             SSLCREDENTIAL_CLASSNAME,
             method_table, method_table_size) != 0) {
        return JNI_ERR;
    }
    return NETTY_JNI_UTIL_JNI_VERSION;
}

void netty_internal_tcnative_SSLCredential_JNI_OnUnLoad(JNIEnv* env, const char* packagePrefix) {
    netty_jni_util_unregister_natives(env, packagePrefix, SSLCREDENTIAL_CLASSNAME);
}
