/*
 * Copyright 2026 SilicaProxy Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.silicaproxy.console.config;

import org.jspecify.annotations.Nullable;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * Signs cookie values with HMAC-SHA256 so that the browser can carry them but not forge them. Every replica
 * shares the same secret ({@code console.session.secret}), so a cookie issued by one is accepted by the others.
 */
public final class CookieSigner {

    private static final String ALGORITHM = "HmacSHA256";
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final SecretKeySpec key;

    public CookieSigner(byte[] secret) {
        this.key = new SecretKeySpec(secret.clone(), ALGORITHM);
    }

    /**
     * {@code base64url(payload) "." base64url(hmac(payload, context))}. The context is signed but not carried :
     * the reader must supply the same one (e.g. the user's current password hash, so that a password change
     * revokes the cookies issued before it).
     */
    public String sign(String payload, String context) {
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        return ENCODER.encodeToString(bytes) + "." + ENCODER.encodeToString(mac(bytes, context));
    }

    public String sign(String payload) {
        return sign(payload, "");
    }

    /**
     * The payload, without checking the signature : only to find which context to verify against.
     */
    public static @Nullable String unverifiedPayload(String value) {
        int dot = value.indexOf('.');
        if (dot <= 0) {
            return null;
        }
        try {
            return new String(DECODER.decode(value.substring(0, dot)), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The payload when the signature matches, null otherwise.
     */
    public @Nullable String verify(String value, String context) {
        int dot = value.indexOf('.');
        if (dot <= 0) {
            return null;
        }
        try {
            byte[] payload = DECODER.decode(value.substring(0, dot));
            byte[] signature = DECODER.decode(value.substring(dot + 1));
            return MessageDigest.isEqual(signature, mac(payload, context))
                    ? new String(payload, StandardCharsets.UTF_8)
                    : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public @Nullable String verify(String value) {
        return verify(value, "");
    }

    private byte[] mac(byte[] payload, String context) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            mac.update(payload);
            mac.update((byte) 0);
            mac.update(context.getBytes(StandardCharsets.UTF_8));
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }
}
