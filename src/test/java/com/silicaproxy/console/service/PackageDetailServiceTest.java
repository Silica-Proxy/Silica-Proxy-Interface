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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

class PackageDetailServiceTest {

    /** Step indexes on the package page : policy, vulnerabilities, API cache, upstream registry, deprecation, quarantine,
     * external validation, live APIs. */
    private static final Map<String, Integer> EXPECTED = Map.ofEntries(
            Map.entry("COMPANY_POLICY", 0),
            Map.entry("PUBLIC_VULN", 1),
            Map.entry("PUBLIC_VULN_MALWARE", 1),
            Map.entry("PUBLIC_VULN_ANOMALY", 1),
            Map.entry("API_CACHE", 2),
            Map.entry("REGISTRY_NOT_FOUND", 3),
            Map.entry("REGISTRY_ERROR", 3),
            Map.entry("UPSTREAM_THROTTLED", 3),
            Map.entry("REGISTRY_DEPRECATION", 4),
            Map.entry("REGISTRY_QUARANTINE", 5),
            Map.entry("EXTERNAL_VALIDATION", 6),
            Map.entry("EXTERNAL_VALIDATION_PENDING", 6),
            Map.entry("EXTERNAL_VALIDATION_UNAVAILABLE", 6),
            Map.entry("EXTERNAL_VALIDATION_CHAIN", 6),
            Map.entry("OSV_LIVE", 7),
            Map.entry("DEPS_DEV", 7),
            Map.entry("API_FALLBACK_ERROR", 7),
            Map.entry("UNIDENTIFIED_ARTIFACT", -1),
            Map.entry("DEFAULT", 7));

    @Test
    void everyDecisionSourceOfTheCatalogHasAnExpectedStep() {
        // A source added to the catalog must be placed (or explicitly not placed) on the package page.
        assertThat(EXPECTED.keySet()).containsExactlyInAnyOrderElementsOf(
                new DecisionSourceCatalog().ordered().stream().map(DecisionSourceCatalog.SourceInfo::code).collect(Collectors.toSet()));
    }

    @Test
    void decisiveIndexMatchesThePipelineStepOfEverySource() {
        EXPECTED.forEach((source, index) -> assertThat(PackageDetailService.decisiveIndex(source)).as(source).isEqualTo(index));
    }

    @Test
    void aThrottlingOfTheLiveApisIsPlacedOnTheLiveStep() {
        // Same source for both : the proxy's reason tells which upstream rate-limited it.
        assertThat(PackageDetailService.decisiveIndex("UPSTREAM_THROTTLED",
                "External vulnerability APIs are rate-limiting the proxy, the package cannot be checked yet. Retry later."))
                .isEqualTo(7);
        assertThat(PackageDetailService.decisiveIndex("UPSTREAM_THROTTLED",
                "The public registry is rate-limiting the proxy, the publication date cannot be verified yet. Retry later."))
                .isEqualTo(3);
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {"null", "UNKNOWN_SOURCE", "''"})
    void noStepIsDecisiveForAMissingOrUnknownSource(String source) {
        assertThat(PackageDetailService.decisiveIndex(source)).isEqualTo(-1);
    }
}
