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

import org.jspecify.annotations.Nullable;

/**
 * Only same-site relative paths are followed after an action : no open redirect.
 */
public final class Redirects {

    private Redirects() {
    }

    public static String safe(@Nullable String target, String fallback) {
        if (target == null || target.isBlank() || !target.startsWith("/") || target.startsWith("//")
                || target.contains("\\") || target.contains("\r") || target.contains("\n")) {
            return fallback;
        }
        return target;
    }

    public static String to(@Nullable String target, String fallback) {
        return "redirect:" + safe(target, fallback);
    }
}
