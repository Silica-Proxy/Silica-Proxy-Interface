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

import com.silicaproxy.console.config.Cookies;
import com.silicaproxy.console.config.I18n;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.List;

/**
 * Ecosystems handled by the proxy, and the global ecosystem filter. The filter is kept in a cookie, not in an
 * HTTP session, so that any replica can serve any request.
 */
public final class Ecosystems {

    public static final List<String> ALL = List.of("npm", "pypi", "maven");
    static final String COOKIE = "CONSOLE_ECOSYSTEM";
    private static final Duration REMEMBERED = Duration.ofDays(365);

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

    public static @Nullable String selected(HttpServletRequest request) {
        return normalize(Cookies.read(request, COOKIE));
    }

    /**
     * Sets the global filter, or clears it when {@code value} is not a known ecosystem.
     */
    public static void select(@Nullable String value, HttpServletRequest request, HttpServletResponse response) {
        String eco = normalize(value);
        if (eco == null) {
            Cookies.clear(request, response, COOKIE);
        } else {
            Cookies.write(request, response, COOKIE, eco, REMEMBERED);
        }
    }

    /**
     * The ecosystem asked in the request, or the global filter when the request does not say.
     */
    public static @Nullable String resolve(@Nullable String requested, HttpServletRequest request) {
        if (requested == null) {
            return selected(request);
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
