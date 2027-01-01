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

import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.PrometheusTextParser;
import com.silicaproxy.console.service.WebhookStatusService.State;
import com.silicaproxy.console.service.WebhookStatusService.WebhookStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookStatusServiceTest {

    private static final PrometheusScraper.Snapshot UNAVAILABLE = new PrometheusScraper.Snapshot(List.of(), Instant.EPOCH, false);

    private static final WebhookStatusService.Counts UNKNOWN = new WebhookStatusService.Counts(null, "HTTP 503");

    private static PrometheusScraper.Snapshot scrape(String text) {
        return new PrometheusScraper.Snapshot(PrometheusTextParser.parse(text), Instant.EPOCH, true);
    }

    private static List<String> alerts(String text) {
        return WebhookAlerts.from(scrape(text), null).stream().map(Alert::message).toList();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
        "https://purge.example.com/events, https://purge.example.com/events",
        "https://****@purge.example.com:8443/events?token=s3cret#x, https://purge.example.com:8443/events",
        "https://user:s3cret@purge.example.com, https://purge.example.com",
        "http://[::1]:9000/hook?a=b, http://[::1]:9000/hook",
        "https://user:s3?cret@purge.example.com/, null",
        "not a url, null",
        "(not set), null"})
    void theUrlLosesItsCredentialsAndItsQueryString(String url, String shown) {
        assertThat(WebhookStatusService.displayUrl(url)).isEqualTo(shown);
    }

    @Test
    void aNameMayHoldDots() {
        WebhookStatus status = WebhookStatusService.build(Map.of(
                "webhooks.lookback-days", "90",
                "webhooks.endpoints.purge.v2.url", "https://a.example/hook",
                "webhooks.endpoints.purge.v2.enabled", "true",
                "webhooks.endpoints.purge.v2.rule-blocked", "true",
                "webhooks.endpoints.purge.v2.repeat-blocked-after-minutes", "0"), null, UNKNOWN, UNAVAILABLE);

        assertThat(status.state()).isEqualTo(State.READY);
        assertThat(status.apis()).singleElement().satisfies(api -> {
            assertThat(api.name()).isEqualTo("purge.v2");
            assertThat(api.settings().events()).containsExactly("rule-blocked");
            assertThat(api.settings().repeat()).isZero();
            assertThat(api.deliveries().pending()).isNull();
            assertThat(api.deliveries().sent()).isNull();
        });
        // The only event it wants is not "already downloaded".
        assertThat(status.analysed()).isFalse();
    }

    @Test
    void theStateFollowsTheConfiguration() {
        assertThat(WebhookStatusService.build(Map.of("quarantine.enabled", "true"), null, UNKNOWN, UNAVAILABLE).state())
                .isEqualTo(State.UNSUPPORTED);
        assertThat(WebhookStatusService.build(Map.of("webhooks.lookback-days", "90", "webhooks.endpoints", "(none)"), null, UNKNOWN,
                UNAVAILABLE).state()).isEqualTo(State.NO_API);
        assertThat(WebhookStatusService.build(Map.of(), "HTTP 500", UNKNOWN, UNAVAILABLE).state()).isEqualTo(State.CONFIG_UNAVAILABLE);
    }

    @Test
    void aCounterNotCreatedYetIsZeroButAGaugeWithoutValueIsUnknown() {
        WebhookMetrics metrics = new WebhookMetrics(scrape("""
                silicaproxy_webhook_blocks_lost_total 0.0
                silicaproxy_webhook_pending{service="purge"} NaN
                silicaproxy_webhook_pending_oldest_age_seconds{service="purge"} NaN
                """));

        assertThat(metrics.deliveries("purge", "SENT")).isZero();
        assertThat(metrics.pending("purge")).isNull();
        assertThat(metrics.oldestAge("purge")).isNull();
        assertThat(metrics.averageCallMillis("purge")).isNull();
        assertThat(new WebhookMetrics(scrape("jvm_threads 3.0")).available()).isFalse();
        assertThat(new WebhookMetrics(scrape("jvm_threads 3.0")).blocksLost()).isNull();
    }

    @Test
    void absentOrHealthyMetricsRaiseNoAlert() {
        assertThat(WebhookAlerts.from(UNAVAILABLE, List.of())).isEmpty();
        assertThat(alerts("jvm_threads 3.0")).isEmpty();
        assertThat(alerts("""
                silicaproxy_webhook_blocks_lost_total 0.0
                silicaproxy_webhook_deliveries_total{result="SENT",service="purge"} 12.0
                silicaproxy_webhook_deliveries_total{result="RETRY",service="purge"} 2.0
                silicaproxy_webhook_pending{service="purge"} 3.0
                silicaproxy_webhook_pending_oldest_age_seconds{service="purge"} 900.0
                silicaproxy_webhook_pending{service="(removed)"} 0.0
                silicaproxy_webhook_pending_oldest_age_seconds{service="(removed)"} 0.0
                """)).isEmpty();
    }

    @Test
    void lostStuckAndRemovedEventsRaiseAlertsLinkedToTheScreen() {
        String scrape = """
                silicaproxy_webhook_blocks_lost_total 5.0
                silicaproxy_webhook_deliveries_total{result="FAILED",service="purge"} 2.0
                silicaproxy_webhook_deliveries_total{result="EXPIRED",service="purge"} 1.0
                silicaproxy_webhook_deliveries_total{result="EXPIRED",service="(removed)"} 4.0
                silicaproxy_webhook_pending{service="purge"} 3.0
                silicaproxy_webhook_pending_oldest_age_seconds{service="purge"} 1260.0
                silicaproxy_webhook_pending{service="(removed)"} 7.0
                silicaproxy_webhook_pending_oldest_age_seconds{service="(removed)"} 99999.0
                """;

        assertThat(WebhookAlerts.from(scrape(scrape), null)).allSatisfy(a -> assertThat(a.link()).isEqualTo("/webhooks"));
        assertThat(alerts(scrape)).containsExactly(
                "Webhook “purge”: 2 event(s) given up since startup",
                "Webhook “purge”: 1 event(s) expired since startup, never received",
                "Webhook “purge”: an event has been waiting for 21 min",
                "Webhooks: 7 event(s) wait for an API that was removed or renamed, and will never be sent",
                "Webhooks: 4 event(s) of removed APIs expired since startup, never received",
                "Webhooks: 5 block event(s) lost since startup, before being stored");
    }

    @ParameterizedTest
    @CsvSource({"901, 15 min", "7199, 119 min", "7200, 2 h", "172799, 47 h", "172800, 2 d"})
    void theAgeOfAStuckEventIsReadable(long seconds, String age) {
        assertThat(alerts("silicaproxy_webhook_pending_oldest_age_seconds{service=\"purge\"} " + seconds
                + "\nsilicaproxy_webhook_pending{service=\"purge\"} 1.0"))
                .containsExactly("Webhook “purge”: an event has been waiting for " + age);
        assertThat(Duration.ofSeconds(seconds)).isGreaterThan(WebhookMetrics.STUCK_AFTER);
    }
}
