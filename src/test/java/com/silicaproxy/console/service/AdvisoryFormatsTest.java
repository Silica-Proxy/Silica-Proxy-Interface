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

import com.silicaproxy.console.service.AdvisoryFormats.Range;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The JSON columns of an advisory are shown as values, not as raw JSON.
 */
class AdvisoryFormatsTest {

    private final AdvisoryFormats advisory = new AdvisoryFormats();

    @Test
    void aJsonArrayOfStringsGivesItsElements() {
        assertThat(advisory.strings("[\"1.0.0\", \"1.0.1\"]")).containsExactly("1.0.0", "1.0.1");
        assertThat(advisory.strings("[]")).isEmpty();
        assertThat(advisory.strings(null)).isEmpty();
    }

    @Test
    void anUnreadableValueIsKeptAsIs() {
        assertThat(advisory.strings("not json [")).containsExactly("not json [");
    }

    @Test
    void osvRangesBecomeReadableIntervals() {
        String json = """
                [{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.3"},{"introduced":"2.0.0"}]},
                 {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"0.9"}]}]""";

        assertThat(advisory.ranges(json)).containsExactly(
                new Range("SEMVER", "≥ 1.0.0, < 1.2.3 · ≥ 2.0.0"),
                new Range("ECOSYSTEM", "≤ 0.9"));
    }

    @Test
    void allVersionsAndExclusiveStartsAreSpelledOut() {
        assertThat(advisory.ranges("[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"}]}]"))
                .containsExactly(new Range("SEMVER", "*"));
        assertThat(advisory.ranges("[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"1.0\",\"exclusive\":true},{\"fixed\":\"2.0\"}]}]"))
                .containsExactly(new Range("ECOSYSTEM", "> 1.0, < 2.0"));
        assertThat(advisory.ranges("[]")).isEmpty();
    }

    @Test
    void knownIdentifiersLinkToTheirPublicPage() {
        assertThat(advisory.url("cve-2024-1")).isEqualTo("https://nvd.nist.gov/vuln/detail/CVE-2024-1");
        assertThat(advisory.url("GHSA-abcd-efgh-ijkl")).isEqualTo("https://github.com/advisories/GHSA-abcd-efgh-ijkl");
        assertThat(advisory.url("MAL-2025-1")).isEqualTo("https://osv.dev/vulnerability/MAL-2025-1");
        assertThat(advisory.url("SOMETHING-1")).isNull();
    }
}
