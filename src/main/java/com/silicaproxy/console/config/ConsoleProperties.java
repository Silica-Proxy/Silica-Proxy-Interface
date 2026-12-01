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
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.List;

/**
 * Console settings ({@code console.*}).
 */
@ConfigurationProperties("console")
public record ConsoleProperties(
        @DefaultValue Proxy proxy,
        @DefaultValue List<User> users,
        @DefaultValue Audit audit,
        @DefaultValue Session session
) {

    public ConsoleProperties {
        users = List.copyOf(users);
    }

    /**
     * How to reach the SilicaProxy REST API (port 8089) and its Prometheus endpoint : the console's only link
     * to the proxy.
     */
    public record Proxy(
            @DefaultValue("http://localhost:8089") String baseUrl,
            @Nullable String apiKeyAudit,
            @Nullable String apiKeyAction,
            @DefaultValue("/actuator/prometheus") String prometheusPath,
            @Nullable String grafanaUrl,
            @DefaultValue("2s") Duration connectTimeout,
            @DefaultValue("10s") Duration readTimeout
    ) {
    }

    /**
     * A console account. {@code passwordHash} is a Spring Security encoded password : {@code {bcrypt}...},
     * or a bare bcrypt hash.
     */
    public record User(String username, String passwordHash, @DefaultValue("VIEWER") Role role) {
    }

    /**
     * Bounds of the queries on the (monthly partitioned) audit table.
     */
    public record Audit(
            @DefaultValue("31") int maxRangeDays,
            @DefaultValue("500") int impactMaxPackages
    ) {
    }

    /**
     * Login and other per-user state live in signed cookies, not in an HTTP session, so that any replica can
     * serve any request. Every replica must share the same {@code secret} (at least 32 bytes) ; without one, a
     * random secret is drawn at startup, which suits a single instance only. {@code timeout} bounds a login :
     * the operator logs in again after it.
     */
    public record Session(@Nullable String secret, @DefaultValue("8h") Duration timeout) {
    }

    /**
     * VIEWER sees everything, OPERATOR can also trigger actions on the proxy.
     */
    public enum Role { VIEWER, OPERATOR }
}
