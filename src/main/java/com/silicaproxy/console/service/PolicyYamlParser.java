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

package com.silicaproxy.console.service;

import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.client.ProxyDtos.SimulationPolicyInput;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.dataformat.yaml.YAMLMapper;

import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Reads rules written like the GitOps policy files :
 * <pre>
 * rules:
 *   - package: "@acme/*"
 *     version: "*"
 *     action: block
 *     reason: dependency confusion
 * </pre>
 * A bare list of rules is accepted too.
 */
public final class PolicyYamlParser {

    private static final YAMLMapper YAML = YAMLMapper.builder().build();

    private PolicyYamlParser() {
    }

    public static List<SimulationPolicyInput> parse(String yaml) {
        if (yaml.isBlank()) {
            throw new IllegalArgumentException(I18n.t("yaml.error.empty"));
        }
        JsonNode root;
        try {
            root = YAML.readTree(yaml);
        } catch (JacksonException e) {
            throw new IllegalArgumentException(I18n.t("yaml.error.invalid", e.getOriginalMessage()), e);
        }
        JsonNode rules = root != null && root.isObject() ? root.get("rules") : root;
        if (rules == null || !rules.isArray()) {
            throw new IllegalArgumentException(I18n.t("yaml.error.noRules"));
        }
        List<SimulationPolicyInput> result = new ArrayList<>();
        int index = 0;
        for (JsonNode rule : rules) {
            index++;
            String pkg = text(rule, "package");
            if (pkg.isBlank()) {
                throw new IllegalArgumentException(I18n.t("yaml.error.package", index));
            }
            // Same requirements as the proxy's GitOps sync : a rule it would skip must not simulate.
            String action = text(rule, "action").toUpperCase(Locale.ROOT);
            if (!"ALLOW".equals(action) && !"BLOCK".equals(action)) {
                throw new IllegalArgumentException(I18n.t("yaml.error.action", index));
            }
            String version = text(rule, "version");
            if (version.isBlank()) {
                throw new IllegalArgumentException(I18n.t("yaml.error.version", index));
            }
            String reason = text(rule, "reason");
            if (reason.isBlank()) {
                throw new IllegalArgumentException(I18n.t("yaml.error.reason", index));
            }
            String expires = text(rule, "expires");
            if (!expires.isBlank()) {
                Instant expiresAt = parseExpiry(expires);
                if (expiresAt == null && "ALLOW".equals(action)) {
                    throw new IllegalArgumentException(I18n.t("yaml.error.expiresUnreadable", index, expires));
                }
                if (expiresAt != null && !expiresAt.isAfter(Instant.now())) {
                    throw new IllegalArgumentException(I18n.t("yaml.error.expired", index, expires));
                }
            }
            result.add(new SimulationPolicyInput(pkg, version, action, reason));
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException(I18n.t("yaml.error.emptyList"));
        }
        return result;
    }

    /**
     * End date as the proxy reads it ({@code GitOpsSyncService.parseExpiry}) : a date is valid through the end of that
     * day (UTC), a date-time without offset is UTC ; {@code null} when unreadable.
     */
    static @Nullable Instant parseExpiry(String raw) {
        String value = raw.strip();
        try {
            return LocalDate.parse(value).plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
        } catch (DateTimeParseException notADate) {
            // Not a date alone : try a date-time below.
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException notAnOffsetDateTime) {
            // No offset : try a local date-time below.
        }
        try {
            return LocalDateTime.parse(value).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? "" : value.asString().strip();
    }
}
