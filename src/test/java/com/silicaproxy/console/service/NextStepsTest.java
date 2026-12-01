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

import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The building blocks of the "what to do" advice.
 */
class NextStepsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void versionsCompareNumericallyAndPreReleasesComeFirst() {
        NextSteps.VersionOrder order = NextSteps.VersionOrder.INSTANCE;
        assertThat(order.compare("4.17.21", "4.17.3")).isPositive();
        assertThat(order.compare("1.0.0-beta.2", "1.0.0")).isNegative();
        assertThat(order.compare("2.0", "2.0.0")).isNegative();
        assertThat(order.compare("1.10", "1.9")).isPositive();
    }

    @Test
    void theFixIsTheEndOfTheRangeThatContainsTheVersion() {
        var ranges = JSON.readTree("""
                [{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"},{"introduced":"2.0.0"},{"fixed":"2.1.3"}]}]""");

        assertThat(NextSteps.fixedVersion(ranges, "2.0.5")).isEqualTo("2.1.3");
        assertThat(NextSteps.fixedVersion(ranges, "1.0.0")).isEqualTo("1.2.6");
    }

    @Test
    void withoutAFixThereIsNothingToSuggest() {
        assertThat(NextSteps.fixedVersion(JSON.readTree("[{\"events\":[{\"introduced\":\"0\"}]}]"), "1.0")).isNull();
        assertThat(NextSteps.fixedVersion(null, "1.0")).isNull();
    }

    @Test
    void alternativesAreTheAllowedVersionsNewestFirst() {
        Instant now = Instant.now();
        List<VersionSeen> seen = List.of(
                new VersionSeen("1.9.0", 1, now, "ALLOW", "API_CACHE", null),
                new VersionSeen("1.10.0", 1, now, "ALLOW", "API_CACHE", null),
                new VersionSeen("2.0.0", 3, now, "BLOCK", "REGISTRY_QUARANTINE", "too young"),
                new VersionSeen("1.8.0", 1, now, "BLOCK", "PUBLIC_VULN_DB", null));

        assertThat(NextSteps.allowedVersions(seen, "2.0.0")).containsExactly("1.10.0", "1.9.0");
    }
}
