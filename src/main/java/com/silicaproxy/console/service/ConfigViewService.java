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
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiException;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Read-only view of the proxy's effective configuration, from the admin API ({@code /api/admin/config}).
 * The proxy masks secrets; the console masks again anything that looks like one.
 */
@Service
public class ConfigViewService {

    static final String MASK = "••••••";
    private static final String MASKED_BY_PROXY = "****";
    private static final Pattern SENSITIVE = Pattern.compile("(?i).*(token|password|secret|credential|api-key|key-read|key-action).*");
    private static final List<String> ECOSYSTEMS = List.of("npm", "pypi", "maven");

    private final ProxyAdminClient admin;

    public ConfigViewService(ProxyAdminClient admin) {
        this.admin = admin;
    }

    /**
     * One leaf property ({@code key} relative to {@code silicaproxy.}).
     */
    public record Property(String key, String value, boolean masked) {

        public String leaf() {
            int dot = key.lastIndexOf('.');
            return dot < 0 ? key : key.substring(dot + 1);
        }
    }

    /**
     * Properties of one domain (first segment : quarantine, external-validation...).
     */
    public record Section(String name, List<Property> properties) {
        public Section {
            properties = List.copyOf(properties);
        }
    }

    /**
     * Plain-language summary of what the proxy enforces for one ecosystem.
     */
    public record EcosystemPolicy(String ecosystem, String quarantine, String severity, String deprecation) {
    }

    /**
     * An external validator.
     */
    public record Validator(String name, boolean enabled, String mode, String failOpen, String blocking, String awaitSeconds,
                            String timeoutSeconds) {
    }

    /**
     * Result : {@code available} false (with {@code reason}) when the proxy could not be reached.
     */
    public record ConfigView(boolean available, @Nullable String reason, List<Section> sections,
                             List<EcosystemPolicy> ecosystems, List<Validator> validators) {
        public ConfigView {
            sections = List.copyOf(sections);
            ecosystems = List.copyOf(ecosystems);
            validators = List.copyOf(validators);
        }

        static ConfigView unavailable(String reason) {
            return new ConfigView(false, reason, List.of(), List.of(), List.of());
        }
    }

    public ConfigView load() {
        try {
            return fromProperties(admin.config().propertiesOrEmpty());
        } catch (ProxyApiException e) {
            return ConfigView.unavailable(e.getMessage());
        }
    }

    static ConfigView fromProperties(Map<String, String> properties) {
        if (properties.isEmpty()) {
            return ConfigView.unavailable(I18n.t("config.noProperties"));
        }
        Map<String, List<Property>> grouped = new TreeMap<>();
        new TreeMap<>(properties).forEach((key, value) -> {
            // The proxy masks secrets itself ("****"); anything that still looks like one is masked again here.
            boolean masked = MASKED_BY_PROXY.equals(value) || SENSITIVE.matcher(key).matches() && !value.isEmpty() && !"(empty)".equals(value);
            // The query string of a webhook URL may hold a token.
            String shown = WebhookStatusService.isEndpointUrl(key) ? WebhookStatusService.displayUrl(value) : value;
            Property property = new Property(key, masked || shown == null ? MASK : shown, masked || shown == null);
            String section = key.contains(".") ? key.substring(0, key.indexOf('.')) : I18n.t("config.generalSection");
            grouped.computeIfAbsent(section, k -> new ArrayList<>()).add(property);
        });
        List<Section> sections = grouped.entrySet().stream().map(e -> new Section(e.getKey(), e.getValue())).toList();
        return new ConfigView(true, null, sections, ecosystemPolicies(properties), validators(properties));
    }

    private static List<EcosystemPolicy> ecosystemPolicies(Map<String, String> v) {
        ProxyRules rules = new ProxyRules(v);
        List<EcosystemPolicy> result = new ArrayList<>();
        for (String eco : ECOSYSTEMS) {
            Integer minDays = rules.quarantineMinAgeDays(eco);
            String quarantine;
            if (minDays != null && minDays == 0) {
                quarantine = "true".equals(v.get("quarantine.enabled"))
                        ? I18n.t("config.quarantine.disabledFor", eco) : I18n.t("config.quarantine.disabled");
            } else {
                quarantine = minDays == null ? I18n.t("config.quarantine.enabled") : I18n.t("config.quarantine.minDays", minDays);
                if (v.containsKey("quarantine.fail-open")) {
                    // What happens when the registry cannot date the version.
                    quarantine += rules.quarantineFailOpen() ? " (fail-open)" : " (fail-closed)";
                }
            }
            ProxyRules.Threshold threshold = rules.threshold(eco, List.of());
            String severity;
            if (threshold == null) {
                severity = "?";
            } else if (!threshold.enabled()) {
                severity = I18n.t("config.severity.disabled");
            } else {
                severity = I18n.t("config.severity.max", threshold.maxSeverity(), String.valueOf(threshold.maxCvss()))
                        + " · " + I18n.t(threshold.blockUnknown() ? "config.severity.unknownBlocked" : "config.severity.unknownAllowed");
            }
            String deprecation;
            if (!"true".equals(v.get("deprecation.enabled"))) {
                deprecation = I18n.t("config.deprecation.unchecked");
            } else {
                deprecation = Boolean.TRUE.equals(rules.deprecationChecked(eco))
                        ? I18n.t("config.deprecation.blocked") : I18n.t("config.deprecation.uncheckedFor", eco);
            }
            result.add(new EcosystemPolicy(eco, quarantine, severity, deprecation));
        }
        return result;
    }

    private static List<Validator> validators(Map<String, String> v) {
        String prefix = "external-validation.services.";
        List<String> names = v.keySet().stream().filter(k -> k.startsWith(prefix))
                .map(k -> k.substring(prefix.length(), k.indexOf('.', prefix.length()) < 0 ? k.length() : k.indexOf('.', prefix.length())))
                .distinct().toList();
        List<Validator> result = new ArrayList<>();
        for (String name : names) {
            String p = prefix + name + ".";
            result.add(new Validator(name, "true".equals(v.get(p + "enabled")), v.getOrDefault(p + "mode", "?"),
                    v.getOrDefault(p + "fail-open", "?"), v.getOrDefault(p + "blocking", "?"),
                    v.getOrDefault(p + "await-verdict-seconds", "0"), v.getOrDefault(p + "timeout-seconds", "?")));
        }
        return result;
    }
}
