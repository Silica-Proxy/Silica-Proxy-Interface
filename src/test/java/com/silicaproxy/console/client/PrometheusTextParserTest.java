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

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PrometheusTextParserTest {

    @Test
    void parsesNamesLabelsAndSpecialValues() {
        List<PrometheusSample> samples = PrometheusTextParser.parse("""
                # HELP x help
                # TYPE x gauge
                silicaproxy_upstream_suspended_hosts 2.0
                silicaproxy_upstream_throttled_total{host="registry.npmjs.org",origin="RELAY",outcome="RESPONSE",} 4.0 1700000000000
                weird{label="a \\"quoted\\", value"} NaN
                broken{label="unterminated 1.0
                """);

        assertThat(samples).hasSize(3);
        assertThat(samples.get(0).value()).isEqualTo(2.0);
        assertThat(samples.get(1).label("host")).isEqualTo("registry.npmjs.org");
        assertThat(samples.get(1).label("outcome")).isEqualTo("RESPONSE");
        assertThat(samples.get(1).value()).isEqualTo(4.0);
        assertThat(samples.get(2).label("label")).isEqualTo("a \"quoted\", value");
        assertThat(samples.get(2).value()).isNaN();
    }

    @Test
    void snapshotIgnoresNaNValues() {
        PrometheusScraper.Snapshot snapshot = new PrometheusScraper.Snapshot(
                PrometheusTextParser.parse("g NaN\ng 3\n"), java.time.Instant.now(), true);
        assertThat(snapshot.value("g")).hasValue(3.0);
        assertThat(snapshot.sum("g")).isEqualTo(3.0);
    }
}
