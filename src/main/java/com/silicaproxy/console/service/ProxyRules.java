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

import com.silicaproxy.console.client.AdminDtos.SeverityMapping;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads the proxy's effective configuration ({@code /api/admin/config}, keys relative to {@code silicaproxy.}) the way
 * the proxy applies it. Mirrors {@code SecurityService.quarantineMinAgeDays / isDeprecationFilteringEnabled} and
 * {@code SeverityPolicy.thresholdFor} : keep both sides in step.
 */
public final class ProxyRules {

    /** Above any CVSS score : no limit (as {@code SeverityThreshold.NO_LIMIT}). */
    static final double NO_LIMIT = 11.0;

    /** Next severity level above the maximum allowed one, and its default lower CVSS bound. */
    private static final Map<String, Map.Entry<String, Double>> NEXT_SEVERITY = Map.of(
            "LOW", Map.entry("MEDIUM", 4.0),
            "MEDIUM", Map.entry("HIGH", 7.0),
            "HIGH", Map.entry("CRITICAL", 9.0));

    private final Map<String, String> v;

    public ProxyRules(Map<String, String> properties) {
        this.v = Map.copyOf(properties);
    }

    public boolean known() {
        return !v.isEmpty();
    }

    private static String eco(String ecosystem) {
        return ecosystem.toLowerCase(Locale.ROOT);
    }

    /**
     * Minimum age in days, {@code 0} when the quarantine does not apply to the ecosystem, {@code null} when unknown.
     * An ecosystem without its own entry uses the default minimum ; one with {@code enabled=false} opts out.
     */
    public @Nullable Integer quarantineMinAgeDays(String ecosystem) {
        if (!known()) {
            return null;
        }
        if (!"true".equals(v.get("quarantine.enabled"))) {
            return 0;
        }
        String prefix = "quarantine.ecosystems." + eco(ecosystem) + ".";
        boolean hasEntry = v.keySet().stream().anyMatch(k -> k.startsWith(prefix));
        if (hasEntry && !"true".equals(v.get(prefix + "enabled"))) {
            return 0;
        }
        String days = hasEntry ? v.get(prefix + "min-age-days") : v.get("quarantine.default-min-age-days");
        try {
            return days == null ? null : Integer.valueOf(days.strip());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public boolean quarantineFailOpen() {
        return "true".equals(v.get("quarantine.fail-open"));
    }

    /**
     * Whether a fail-open on registry error still queries the live vulnerability APIs (proxy default : true) ;
     * {@code null} when the configuration is unknown.
     */
    public @Nullable Boolean vulnerabilitiesCheckedOnRegistryError() {
        if (!known()) {
            return null;
        }
        return !"false".equals(v.get("quarantine.check-vulnerabilities-on-registry-error"));
    }

    /** Deprecated (npm) / yanked (PyPI) versions are blocked only when explicitly enabled for the ecosystem. */
    public @Nullable Boolean deprecationChecked(String ecosystem) {
        if (!known()) {
            return null;
        }
        return "true".equals(v.get("deprecation.enabled")) && "true".equals(v.get("deprecation.ecosystems." + eco(ecosystem)));
    }

    /** Live vulnerability APIs the proxy queries (OSV, deps.dev), in order ; {@code null} when the configuration is unknown. */
    public @Nullable List<String> liveSources() {
        if (!known()) {
            return null;
        }
        // Order of the proxy's fallback chain : OSV then deps.dev.
        return List.of(Map.entry("osv", "OSV"), Map.entry("deps-dev", "deps.dev")).stream()
                .filter(e -> !"false".equals(v.get("api-fallback." + e.getKey() + ".enabled")))
                .map(Map.Entry::getValue)
                .toList();
    }

    /** Whether an ALLOW verdict is written to the API cache ; {@code null} when the configuration is unknown. */
    public @Nullable Boolean allowVerdictCached() {
        if (!known()) {
            return null;
        }
        String ttl = v.get("api-cache.allow-verdict-ttl-minutes");
        boolean ttlPositive = true;
        if (ttl != null) {
            try {
                ttlPositive = Long.parseLong(ttl.strip()) > 0;
            } catch (NumberFormatException e) {
                ttlPositive = true;
            }
        }
        return !"false".equals(v.get("api-cache.cache-allow-verdict")) && ttlPositive;
    }

    /**
     * An external validation service as the proxy runs it. Defaults of the proxy's record : {@code enabled} false,
     * {@code blocking} and {@code fail-open} true.
     */
    public record ExternalService(String name, boolean enabled, boolean blocking, boolean failOpen, String mode) {

        /** Its BLOCKED verdicts are enforced (ExternalValidationService.checkPermanentBlock). */
        public boolean enforced() {
            return enabled && blocking;
        }

        /** Without a verdict (pending, timeout, error) it blocks temporarily ; otherwise it lets the package through. */
        public boolean closed() {
            return enabled && blocking && !failOpen;
        }

        /** {@code null} when active and blocking, else the i18n suffix of why its verdicts do not count. */
        public @Nullable String ignoredBecause() {
            if (!enabled) {
                return "disabled";
            }
            return blocking ? null : "nonBlocking";
        }
    }

    private static final String SERVICES = "external-validation.services.";

    /** Services configured on the proxy, by name ; {@code null} when the configuration is unknown. */
    public @Nullable Map<String, ExternalService> externalServices() {
        if (!known()) {
            return null;
        }
        Map<String, ExternalService> result = new java.util.TreeMap<>();
        v.keySet().stream().filter(k -> k.startsWith(SERVICES))
                .map(k -> k.substring(SERVICES.length()))
                .filter(rest -> rest.indexOf('.') > 0)
                .map(rest -> rest.substring(0, rest.indexOf('.')))
                .distinct()
                .forEach(name -> {
                    String p = SERVICES + name + ".";
                    result.put(name, new ExternalService(name, "true".equals(v.get(p + "enabled")),
                            !"false".equals(v.get(p + "blocking")), !"false".equals(v.get(p + "fail-open")),
                            v.getOrDefault(p + "mode", "?")));
                });
        return result;
    }

    /**
     * Severity threshold of an ecosystem. {@code enabled} false : only malware is blocked.
     */
    public record Threshold(boolean enabled, String maxSeverity, double maxCvss, double severityFloor, boolean blockUnknown) {

        /** Same rule as the proxy's SQL and live API evaluation, on the (possibly inherited) score. */
        public boolean blocks(@Nullable Double score, boolean malware) {
            if (malware) {
                return true;
            }
            if (!enabled) {
                return false;
            }
            if (score == null) {
                return blockUnknown;
            }
            return score > maxCvss || score >= severityFloor;
        }
    }

    public @Nullable Threshold threshold(String ecosystem, List<SeverityMapping> mappings) {
        if (!known()) {
            return null;
        }
        boolean blockUnknown = !"ALLOW".equalsIgnoreCase(v.getOrDefault("severity-threshold.unknown-severity-action", "BLOCK"));
        if (!"true".equals(v.get("severity-threshold.enabled"))) {
            return new Threshold(false, "", NO_LIMIT, NO_LIMIT, false);
        }
        String prefix = "severity-threshold.ecosystems." + eco(ecosystem) + ".";
        boolean hasEntry = v.keySet().stream().anyMatch(k -> k.startsWith(prefix));
        String level = hasEntry ? v.get(prefix + "max-allowed-severity") : v.get("severity-threshold.default-max-allowed-severity");
        String cvss = hasEntry ? v.get(prefix + "max-allowed-cvss") : v.get("severity-threshold.default-max-allowed-cvss");
        if (level == null || cvss == null) {
            return null;
        }
        try {
            return new Threshold(true, level.toUpperCase(Locale.ROOT), Double.parseDouble(cvss.strip()),
                    severityFloor(level, mappings), blockUnknown);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static double severityFloor(String maxAllowedSeverity, List<SeverityMapping> mappings) {
        Map.Entry<String, Double> next = NEXT_SEVERITY.get(maxAllowedSeverity.toUpperCase(Locale.ROOT));
        if (next == null) {
            return NO_LIMIT;
        }
        return mappings.stream().filter(m -> m.level().equalsIgnoreCase(next.getKey())).findFirst()
                .map(m -> m.minCvss().doubleValue()).orElse(next.getValue());
    }
}
