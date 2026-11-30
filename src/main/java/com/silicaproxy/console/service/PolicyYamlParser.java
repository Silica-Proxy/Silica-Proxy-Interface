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
            String version = text(rule, "version");
            String action = text(rule, "action").toUpperCase(Locale.ROOT);
            if (!"ALLOW".equals(action) && !"BLOCK".equals(action)) {
                throw new IllegalArgumentException(I18n.t("yaml.error.action", index));
            }
            String reason = text(rule, "reason");
            result.add(new SimulationPolicyInput(pkg, version.isBlank() ? "*" : version, action,
                    reason.isBlank() ? null : reason));
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException(I18n.t("yaml.error.emptyList"));
        }
        return result;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? "" : value.asString().strip();
    }
}
