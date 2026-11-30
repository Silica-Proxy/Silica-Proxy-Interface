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

package com.silicaproxy.console.client;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.assertj.core.api.Assertions.assertThat;

class ProxyErrorBodiesTest {

    @Test
    void readsMessageOrProblemDetail() {
        assertThat(ProxyErrorBodies.extractMessage("{\"message\":\"already running\"}")).isEqualTo("already running");
        assertThat(ProxyErrorBodies.extractMessage("{\"title\":\"Bad Request\",\"detail\":\"'limit' must be...\"}"))
                .isEqualTo("'limit' must be...");
        assertThat(ProxyErrorBodies.extractMessage("plain text")).isEqualTo("plain text");
        assertThat(ProxyErrorBodies.extractMessage(null)).isEmpty();
    }

    @Test
    void describesTheUsualStatuses() {
        assertThat(ProxyApiClient.describe(HttpStatus.UNAUTHORIZED, "")).contains("API key refused");
        assertThat(ProxyApiClient.describe(HttpStatus.CONFLICT, "{\"message\":\"busy\"}")).isEqualTo("busy (409)");
        assertThat(ProxyApiClient.describe(HttpStatus.BAD_REQUEST, "{\"detail\":\"bad\"}")).isEqualTo("Proxy error 400: bad");
        assertThat(ProxyApiClient.describe(HttpStatus.TOO_MANY_REQUESTS, "")).contains("retry in a few seconds");
        assertThat(ProxyApiClient.describe(HttpStatus.SERVICE_UNAVAILABLE, "")).contains("shorten the period");
    }
}
