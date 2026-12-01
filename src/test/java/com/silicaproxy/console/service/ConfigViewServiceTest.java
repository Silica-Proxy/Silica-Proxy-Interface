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

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ConfigViewServiceTest {

    @Test
    void summarisesThePolicyPerEcosystemAndMasksSecrets() {
        ConfigViewService.ConfigView view = ConfigViewService.fromProperties(Map.of(
                "quarantine.enabled", "true",
                "quarantine.default-min-age-days", "7",
                "quarantine.ecosystems.pypi.enabled", "false",
                "severity-threshold.enabled", "false",
                "deprecation.enabled", "true",
                "security.api-auth.key-read", "****",
                "gitops.clone-token", "leaked-if-not-masked"));

        assertThat(view.available()).isTrue();
        assertThat(view.ecosystems()).filteredOn(e -> e.ecosystem().equals("npm")).singleElement()
                .satisfies(e -> assertThat(e.quarantine()).isEqualTo("7 day(s) minimum"));
        assertThat(view.ecosystems()).filteredOn(e -> e.ecosystem().equals("pypi")).singleElement()
                .satisfies(e -> assertThat(e.quarantine()).isEqualTo("disabled for pypi"));
        assertThat(view.sections()).flatMap(ConfigViewService.Section::properties)
                .filteredOn(p -> p.key().equals("gitops.clone-token")).singleElement()
                .satisfies(p -> assertThat(p.value()).isEqualTo(ConfigViewService.MASK));
    }

    @Test
    void followsTheProxyRulesForSeverityAndDeprecation() {
        ConfigViewService.ConfigView view = ConfigViewService.fromProperties(Map.ofEntries(
                Map.entry("quarantine.enabled", "true"),
                Map.entry("quarantine.fail-open", "false"),
                Map.entry("quarantine.default-min-age-days", "7"),
                Map.entry("quarantine.ecosystems.maven.enabled", "false"),
                Map.entry("quarantine.ecosystems.maven.min-age-days", "5"),
                Map.entry("severity-threshold.enabled", "true"),
                Map.entry("severity-threshold.default-max-allowed-severity", "CRITICAL"),
                Map.entry("severity-threshold.default-max-allowed-cvss", "7.0"),
                Map.entry("severity-threshold.ecosystems.npm.max-allowed-severity", "HIGH"),
                Map.entry("severity-threshold.ecosystems.npm.max-allowed-cvss", "9.0"),
                Map.entry("severity-threshold.unknown-severity-action", "BLOCK"),
                Map.entry("deprecation.enabled", "true"),
                Map.entry("deprecation.ecosystems.npm", "true")));

        assertThat(view.ecosystems()).extracting(ConfigViewService.EcosystemPolicy::ecosystem,
                        ConfigViewService.EcosystemPolicy::quarantine, ConfigViewService.EcosystemPolicy::severity,
                        ConfigViewService.EcosystemPolicy::deprecation)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple("npm", "7 day(s) minimum (fail-closed)",
                                "max allowed HIGH / CVSS 9.0 · unscored advisory: blocked", "blocked"),
                        // No entry of its own : default threshold ; deprecation only checked when listed as true.
                        org.assertj.core.groups.Tuple.tuple("pypi", "7 day(s) minimum (fail-closed)",
                                "max allowed CRITICAL / CVSS 7.0 · unscored advisory: blocked", "not checked for pypi"),
                        org.assertj.core.groups.Tuple.tuple("maven", "disabled for maven",
                                "max allowed CRITICAL / CVSS 7.0 · unscored advisory: blocked", "not checked for maven"));
    }

    @Test
    void aDisabledSeverityThresholdOnlyBlocksMalware() {
        assertThat(ConfigViewService.fromProperties(Map.of("severity-threshold.enabled", "false")).ecosystems())
                .allSatisfy(e -> assertThat(e.severity()).isEqualTo("threshold disabled: only malware is blocked"));
    }

    @Test
    void anEmptyAnswerIsUnavailable() {
        assertThat(ConfigViewService.fromProperties(Map.of()).available()).isFalse();
    }
}
