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
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Same answers as SecurityService / SeverityPolicy of the proxy for the same configuration. */
class ProxyRulesTest {

    private static final Map<String, String> CONFIG = Map.ofEntries(
            Map.entry("quarantine.enabled", "true"),
            Map.entry("quarantine.default-min-age-days", "7"),
            Map.entry("quarantine.ecosystems.npm.enabled", "true"),
            Map.entry("quarantine.ecosystems.npm.min-age-days", "3"),
            Map.entry("quarantine.ecosystems.maven.enabled", "false"),
            Map.entry("quarantine.ecosystems.maven.min-age-days", "5"),
            Map.entry("quarantine.ecosystems.cargo.min-age-days", "2"),
            Map.entry("deprecation.enabled", "true"),
            Map.entry("deprecation.ecosystems.npm", "true"),
            Map.entry("deprecation.ecosystems.pypi", "false"),
            Map.entry("severity-threshold.enabled", "true"),
            Map.entry("severity-threshold.default-max-allowed-severity", "CRITICAL"),
            Map.entry("severity-threshold.default-max-allowed-cvss", "7.0"),
            Map.entry("severity-threshold.ecosystems.npm.max-allowed-severity", "HIGH"),
            Map.entry("severity-threshold.ecosystems.npm.max-allowed-cvss", "9.5"),
            Map.entry("severity-threshold.ecosystems.pypi.max-allowed-severity", "MEDIUM"),
            Map.entry("severity-threshold.ecosystems.pypi.max-allowed-cvss", "8.0"),
            Map.entry("severity-threshold.unknown-severity-action", "ALLOW"));

    private final ProxyRules rules = new ProxyRules(CONFIG);

    @Test
    void quarantine() {
        assertThat(rules.quarantineMinAgeDays("npm")).isEqualTo(3);
        assertThat(rules.quarantineMinAgeDays("NPM")).isEqualTo(3);
        assertThat(rules.quarantineMinAgeDays("maven")).isZero();
        // An entry without "enabled" is disabled (boolean default of the proxy's record).
        assertThat(rules.quarantineMinAgeDays("cargo")).isZero();
        // No entry : default minimum.
        assertThat(rules.quarantineMinAgeDays("pypi")).isEqualTo(7);
        assertThat(new ProxyRules(Map.of("quarantine.enabled", "false")).quarantineMinAgeDays("npm")).isZero();
        assertThat(new ProxyRules(Map.of()).quarantineMinAgeDays("npm")).isNull();
    }

    @Test
    void deprecationIsOnlyCheckedWhenExplicitlyEnabled() {
        assertThat(rules.deprecationChecked("npm")).isTrue();
        assertThat(rules.deprecationChecked("pypi")).isFalse();
        assertThat(rules.deprecationChecked("maven")).isFalse();
        assertThat(new ProxyRules(Map.of()).deprecationChecked("npm")).isNull();
    }

    @Test
    void severityThresholdBlocksOverTheScoreOrFromTheNextLevel() {
        ProxyRules.Threshold npm = rules.threshold("npm", List.of());
        // HIGH allowed : CRITICAL (9.0 by default) blocks even under max-allowed-cvss 9.5.
        assertThat(npm.blocks(8.9, false)).isFalse();
        assertThat(npm.blocks(9.0, false)).isTrue();
        assertThat(npm.blocks(null, false)).isFalse();
        assertThat(npm.blocks(null, true)).isTrue();

        // The severity mappings of the proxy move the floor.
        ProxyRules.Threshold mapped = rules.threshold("npm",
                List.of(new SeverityMapping("CRITICAL", new BigDecimal("9.5"), BigDecimal.TEN)));
        assertThat(mapped.blocks(9.2, false)).isFalse();
        assertThat(mapped.blocks(9.6, false)).isTrue();

        ProxyRules.Threshold pypi = rules.threshold("pypi", List.of());
        assertThat(pypi.blocks(6.9, false)).isFalse();
        assertThat(pypi.blocks(7.0, false)).isTrue();

        // No entry : default threshold, CRITICAL has no next level, only the CVSS limit applies.
        ProxyRules.Threshold maven = rules.threshold("maven", List.of());
        assertThat(maven.blocks(7.0, false)).isFalse();
        assertThat(maven.blocks(7.1, false)).isTrue();
    }

    @Test
    void aDisabledThresholdOnlyBlocksMalware() {
        ProxyRules.Threshold disabled = new ProxyRules(Map.of("severity-threshold.enabled", "false")).threshold("npm", List.of());
        assertThat(disabled.enabled()).isFalse();
        assertThat(disabled.blocks(10.0, false)).isFalse();
        assertThat(disabled.blocks(null, false)).isFalse();
        assertThat(disabled.blocks(1.0, true)).isTrue();
    }

    @Test
    void externalServicesWithTheProxyDefaults() {
        Map<String, ProxyRules.ExternalService> services = new ProxyRules(Map.of(
                "external-validation.services.a.enabled", "true",
                "external-validation.services.a.mode", "SYNC",
                "external-validation.services.b.enabled", "true",
                "external-validation.services.b.blocking", "false",
                "external-validation.services.b.mode", "ASYNC",
                "external-validation.services.c.mode", "SYNC",
                "external-validation.services.d.enabled", "true",
                "external-validation.services.d.fail-open", "false",
                "external-validation.retry-after-seconds", "30")).externalServices();

        assertThat(services).containsOnlyKeys("a", "b", "c", "d");
        // blocking and fail-open default to true, enabled to false.
        assertThat(services.get("a").enforced()).isTrue();
        assertThat(services.get("a").closed()).isFalse();
        assertThat(services.get("b").ignoredBecause()).isEqualTo("nonBlocking");
        assertThat(services.get("c").ignoredBecause()).isEqualTo("disabled");
        assertThat(services.get("d").closed()).isTrue();
        assertThat(new ProxyRules(Map.of()).externalServices()).isNull();
    }

    @Test
    void liveSourcesAndAllowCachingFollowTheConfiguration() {
        assertThat(new ProxyRules(Map.of("x", "y")).liveSources()).containsExactly("OSV", "deps.dev");
        assertThat(new ProxyRules(Map.of("api-fallback.osv.enabled", "false")).liveSources()).containsExactly("deps.dev");
        assertThat(new ProxyRules(Map.of("api-fallback.osv.enabled", "false",
                "api-fallback.deps-dev.enabled", "false")).liveSources()).isEmpty();
        assertThat(new ProxyRules(Map.of()).liveSources()).isNull();

        assertThat(new ProxyRules(Map.of("api-cache.cache-allow-verdict", "false")).allowVerdictCached()).isFalse();
        assertThat(new ProxyRules(Map.of("api-cache.allow-verdict-ttl-minutes", "0")).allowVerdictCached()).isFalse();
        assertThat(new ProxyRules(Map.of("api-cache.allow-verdict-ttl-minutes", "1440")).allowVerdictCached()).isTrue();
        assertThat(new ProxyRules(Map.of()).allowVerdictCached()).isNull();
    }
}
