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

import com.silicaproxy.console.client.AdminDtos.EffectiveConfig;
import com.silicaproxy.console.client.PrometheusSample;
import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.PrometheusTextParser;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyDtos.HealthReport;
import com.silicaproxy.console.service.StatusService.EnforcementMode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Where the console reads the enforcement mode of the proxy.
 */
class StatusServiceTest {

    private final ProxyApiClient api = mock();
    private final ProxyAdminClient admin = mock();
    private final PrometheusScraper prometheus = mock();
    private final StatusService service = new StatusService(api, admin, prometheus);

    @BeforeEach
    void aHealthyProxyWithoutGauge() {
        when(api.health()).thenReturn(new HealthReport("UP", Map.of()));
        metrics("");
    }

    @ParameterizedTest
    @CsvSource({"1.0, OBSERVE", "0.0, ENFORCE"})
    void theGaugeGivesTheModeWithoutAnotherCall(String value, EnforcementMode expected) {
        metrics("silicaproxy_enforcement_observing " + value + "\n");

        assertThat(service.current().enforcement()).isEqualTo(expected);
        verify(admin, never()).config();
    }

    @ParameterizedTest
    @CsvSource({"OBSERVE, true", "ENFORCE, false", "observe, true", "SOMETHING_NEW, false"})
    void withoutGaugeTheConfigurationGivesIt(String mode, boolean observing) {
        when(admin.config()).thenReturn(new EffectiveConfig(Map.of("enforcement.mode", mode)));

        assertThat(service.current().observing()).isEqualTo(observing);
    }

    @Test
    void anOlderProxyHasAnUnknownMode() {
        when(admin.config()).thenReturn(new EffectiveConfig(Map.of("quarantine.enabled", "true")));

        assertThat(service.current().enforcement()).isEqualTo(EnforcementMode.UNKNOWN);
        assertThat(service.current().observing()).isFalse();
    }

    @Test
    void anUnreachableProxyHasAnUnknownModeAndIsNotAskedForItsConfiguration() {
        ProxyApiException down = mock();
        when(api.health()).thenThrow(down);

        assertThat(service.current().enforcement()).isEqualTo(EnforcementMode.UNKNOWN);
        verify(admin, never()).config();
    }

    private void metrics(String text) {
        List<PrometheusSample> samples = PrometheusTextParser.parse(text);
        when(prometheus.current()).thenReturn(new PrometheusScraper.Snapshot(samples, Instant.now(), true));
    }
}
