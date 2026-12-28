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

import com.silicaproxy.console.client.AdminDtos.Outcome;
import com.silicaproxy.console.client.AdminDtos.Summary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class AdminDtosTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @ParameterizedTest
    @CsvSource({
        "ALLOW, API_CACHE, ALLOW",
        "ALLOW, EXTERNAL_VALIDATION_PENDING, ALLOW",
        "BLOCK, REGISTRY_QUARANTINE, BLOCK",
        "BLOCK, UPSTREAM_THROTTLED, RETRY",
        "WOULD_BLOCK, PUBLIC_VULN_MALWARE, WOULD_BLOCK",
        "WOULD_BLOCK, EXTERNAL_VALIDATION_PENDING, WOULD_RETRY",
        "WOULD_BLOCK, UPSTREAM_THROTTLED, WOULD_RETRY"})
    void theOutcomeDependsOnTheVerdictAndTheStep(String verdict, String source, Outcome expected) {
        assertThat(Outcome.of(verdict, source)).isEqualTo(expected);
        assertThat(expected.observed()).isEqualTo("WOULD_BLOCK".equals(verdict));
    }

    @Test
    void aMalwareIsRecognisedByItsStepOrByTheAdvisoryOfItsReason() {
        assertThat(AdminDtos.malware("PUBLIC_VULN_MALWARE", null)).isTrue();
        assertThat(AdminDtos.malware("OSV_LIVE", "Affected by MAL-2026-12, GHSA-x")).isTrue();
        assertThat(AdminDtos.malware("PUBLIC_VULN", "GHSA-x")).isFalse();
        assertThat(AdminDtos.malware("PUBLIC_VULN", "package NORMAL-1 is vulnerable")).isFalse();
        assertThat(AdminDtos.malwareId("Affected by MAL-2026-12, GHSA-x")).isEqualTo("MAL-2026-12");
    }

    @Test
    void theSummaryOfAnOlderProxyHasNoObservation() {
        Summary summary = JSON.readValue("""
                {"totals":{"total":3,"allowed":1,"blocked":1,"retryLater":1,"avgMs":4.0,"p95Ms":5.0},
                 "series":[{"start":"2026-12-01T00:00:00Z","allowed":1,"blocked":1,"retryLater":1}]}""", Summary.class);

        assertThat(summary.totals().observed()).isFalse();
        assertThat(summary.series().getFirst().wouldBlock()).isZero();
        assertThat(summary.wouldBlockChecks()).isEmpty();
        assertThat(summary.wouldRetryChecks()).isEmpty();
    }
}
