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

package com.silicaproxy.console.web;

import com.silicaproxy.console.config.I18n;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Ecosystems handled by the proxy, and the global ecosystem filter kept in the HTTP session.
 */
public final class Ecosystems {

    public static final List<String> ALL = List.of("npm", "pypi", "maven");
    static final String SESSION_KEY = "console.ecosystem";

    private Ecosystems() {
    }

    /**
     * A valid ecosystem, or null for "all".
     */
    public static @Nullable String normalize(@Nullable String value) {
        if (value == null) {
            return null;
        }
        String lower = value.strip().toLowerCase(java.util.Locale.ROOT);
        return ALL.contains(lower) ? lower : null;
    }

    public static @Nullable String selected(HttpSession session) {
        return session.getAttribute(SESSION_KEY) instanceof String eco ? eco : null;
    }

    /**
     * The ecosystem asked in the request, or the global filter when the request does not say.
     */
    public static @Nullable String resolve(@Nullable String requested, HttpSession session) {
        if (requested == null) {
            return selected(session);
        }
        return normalize(requested);
    }

    public static String require(@Nullable String value) {
        String eco = normalize(value);
        if (eco == null) {
            throw new IllegalArgumentException(I18n.t("error.unknownEcosystem", value));
        }
        return eco;
    }
}
