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

package com.silicaproxy.console.web;

import com.github.tomakehurst.wiremock.client.WireMock;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** The {@code /webhooks} page : settings from the configuration, figures from the metrics, either of which may be missing. */
class WebhooksPageTest extends ProxyPageTestSupport {

    private static final String NO_API = "\"webhooks.lookback-days\":\"90\",\"webhooks.endpoints\":\"(none)\"";
    private static final String APIS = """
            "webhooks.lookback-days":"90",
            "webhooks.endpoints.purge.url":"https://****@purge.example.com/events?token=s3cret","webhooks.endpoints.purge.api-key":"****",
            "webhooks.endpoints.purge.enabled":"true","webhooks.endpoints.purge.danger-already-downloaded":"true",
            "webhooks.endpoints.purge.danger-blocked":"true","webhooks.endpoints.purge.rule-blocked":"false",
            "webhooks.endpoints.purge.unverified-blocked":"false","webhooks.endpoints.purge.repeat-blocked-after-minutes":"1440",
            "webhooks.endpoints.purge.allow-internal-network":"true","webhooks.endpoints.purge.include-url-params":"false",
            "webhooks.endpoints.tickets.url":"https://tickets.example.com/","webhooks.endpoints.tickets.enabled":"false"\
            """;
    private static final String METRICS = """
            silicaproxy_webhook_blocks_lost_total 5.0
            silicaproxy_webhook_blocks_queued 2.0
            silicaproxy_webhook_late_verdicts_total 6.0
            silicaproxy_webhook_analysis_existing_cves_total 8.0
            silicaproxy_webhook_analysis_runs_total{outcome="SUCCESS",type="FULL"} 11.0
            silicaproxy_webhook_analysis_runs_total{outcome="FAILURE",type="MALWARE"} 9.0
            silicaproxy_webhook_deliveries_total{result="SENT",service="purge"} 5.0
            silicaproxy_webhook_deliveries_total{result="RETRY",service="purge"} 13.0
            silicaproxy_webhook_deliveries_total{result="FAILED",service="purge"} 2.0
            silicaproxy_webhook_call_seconds_count{service="purge"} 10.0
            silicaproxy_webhook_call_seconds_sum{service="purge"} 0.4
            silicaproxy_webhook_pending{service="purge"} 3.0
            silicaproxy_webhook_pending_oldest_age_seconds{service="purge"} 1260.0
            silicaproxy_webhook_pending{service="tickets"} 0.0
            silicaproxy_webhook_pending_oldest_age_seconds{service="tickets"} 0.0
            silicaproxy_webhook_pending{service="(removed)"} 7.0
            silicaproxy_webhook_pending_oldest_age_seconds{service="(removed)"} 7200.0
            """;

    private static void config(String mode, String properties) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/config"))
                .willReturn(okJson("{\"properties\":{\"enforcement.mode\":\"" + mode + "\"," + properties + "}}")));
    }

    private static void counts(String rows) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/webhooks/summary")).willReturn(okJson("{\"rows\":[" + rows + "]}")));
    }

    private static void metrics(String text) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/actuator/prometheus")).willReturn(aResponse().withStatus(200).withBody(text)));
    }

    private static Element row(Document page, String api) {
        return page.select("#webhooks-apis tbody tr").stream()
                .filter(tr -> tr.selectFirst("b") != null && tr.selectFirst("b").text().equals(api)).findFirst().orElseThrow();
    }

    private static List<String> instanceRows(Document page) {
        return page.select("#webhooks-instance tbody tr").eachText();
    }

    @Test
    void eachApiShowsItsSettingsAndItsDeliveries() throws Exception {
        config("ENFORCE", APIS);
        metrics(METRICS);
        counts("{\"endpoint\":\"purge\",\"sent\":1200,\"failed\":4},{\"endpoint\":\"old\",\"sent\":9,\"failed\":1},"
                + "{\"endpoint\":\"older\",\"sent\":0,\"failed\":2}");

        Document page = render(get("/webhooks"), "en");

        Element purge = row(page, "purge");
        assertThat(purge.select("td").eachText().subList(1, 7))
                .containsExactly("yes", "Danger already downloaded Danger blocked", "3", "21 min", "1,200", "4");
        assertThat(purge.select("a").eachAttr("href")).containsExactly(
                "/webhooks/deliveries?range=24h&endpoint=purge&status=SENT", "/webhooks/deliveries?range=24h&endpoint=purge&status=FAILED");
        assertThat(purge.text()).contains("https://purge.example.com/events", "same block sent again after 24 h", "internal network allowed")
                .doesNotContain("URL parameters");
        Element tickets = row(page, "tickets");
        assertThat(tickets.select("td").eachText().subList(1, 7)).containsExactly("no", "none: never called", "0", "—", "0", "0");
        assertThat(page.selectFirst("#webhooks-removed").select("td").eachText().subList(1, 5)).containsExactly("7", "2 h", "9", "3");
        assertThat(page.select("#webhooks-removed a")).isEmpty();
        assertThat(page.select("#webhooks-apis th").eachText()).contains("Sent (24h)", "Given up (24h)");
        assertThat(instanceRows(page)).containsExactly("purge 13 0 40 ms", "tickets 0 0 —", "Removed APIs 0 0 —");
        assertThat(page.html()).doesNotContain("s3cret", "****");
        assertThat(page.select("#page .flash")).isEmpty();
        assertThat(page.select(".sidebar nav a.active").eachAttr("href")).containsExactly("/webhooks");
    }

    @Test
    void theHealthAndTheGlobalSettingsAreShown() throws Exception {
        config("ENFORCE", APIS);
        metrics(METRICS);

        Document page = render(get("/webhooks"), "en");

        assertThat(page.select("#webhooks-analysis a[href='/downloads/dangerous']")).hasSize(1);
        assertThat(page.select("#webhooks-analysis tbody tr").eachText()).containsExactly("Full 11 0 0", "Malware only 0 9 0");
        assertThat(page.select("#webhooks-analysis dd > span:first-child").eachText()).containsExactly("6", "8");
        assertThat(page.select("#webhooks-blocks dd").eachText()).containsExactly("2", "5");
        assertThat(page.select("#webhooks-settings dd").eachText()).containsExactly("last 90 day(s)", "ENFORCE");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | they are the same on every instance   | since its startup",
        "fr | ils sont identiques sur toutes les instances | depuis son démarrage"})
    void thePageSaysWhereItsFiguresComeFrom(String language, String gauges, String counters) throws Exception {
        config("ENFORCE", APIS);
        metrics(METRICS);

        Document page = render(get("/webhooks"), language);

        assertThat(page.selectFirst("#webhooks-scope").text()).contains(gauges);
        assertThat(page.selectFirst("#webhooks-instance").text()).contains(counters);
        assertThat(page.html()).doesNotContain("??");
    }

    @Test
    void theDashboardAlertsLinkToThePage() throws Exception {
        config("ENFORCE", APIS);
        metrics(METRICS);

        Document body = render(get("/dashboard/body").header("HX-Request", "true"), "fr");

        assertThat(body.select("#alerts a[href='/webhooks']").eachText()).containsExactly(
                "Webhook « purge » : 1 événement(s) abandonné(s) ces dernières 24 heures",
                "Webhook « purge » : un événement attend depuis 21 min",
                "Webhooks : 7 événement(s) en attente pour une API supprimée ou renommée, jamais envoyé(s) en l’état",
                "Webhooks : 5 événement(s) de blocage perdu(s) depuis le démarrage, avant enregistrement");
    }

    @Test
    void withoutApiThePageSaysSo() throws Exception {
        config("ENFORCE", NO_API);
        metrics("silicaproxy_webhook_blocks_lost_total 0.0\n");

        Document page = render(get("/webhooks"), "en");

        assertThat(page.selectFirst("#webhooks-apis td.empty").text()).startsWith("No API configured");
        assertThat(page.select("#webhooks-analysis").text()).contains("the recheck does not run");
        assertThat(page.select("#webhooks-scope, #webhooks-instance, #webhooks-removed, #page .flash")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = {200, 500})
    void withoutWebhookMetricsTheFiguresAreUnknownNotZero(int status) throws Exception {
        config("ENFORCE", APIS);
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/actuator/prometheus"))
                .willReturn(aResponse().withStatus(status).withBody("jvm_threads_live_threads 12.0\n")));

        Document page = render(get("/webhooks"), "en");

        assertThat(page.selectFirst("#webhooks-metrics-unavailable").text()).contains("unknown, not zero");
        assertThat(row(page, "purge").select("td").eachText().subList(3, 7)).as("the counts do not come from the metrics")
                .containsExactly("—", "—", "1", "1");
        assertThat(instanceRows(page)).containsExactly("purge — — —", "tickets — — —");
        assertThat(page.select("#webhooks-blocks dd").eachText()).containsOnly("—");
        assertThat(render(get("/dashboard/body").header("HX-Request", "true"), "en").select("#alerts a[href='/webhooks']").eachText())
                .as("neither does this alert").containsExactly("Webhook “purge”: 1 event(s) given up in the last 24 hours");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "502 | this proxy does not count them (HTTP 502), update it.",
        "503 | Sent and given up events unknown"})
    void withoutSummaryOnlyTheCountsAreUnknown(int status, String message) throws Exception {
        config("ENFORCE", APIS);
        metrics(METRICS);
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/webhooks/summary")).willReturn(aResponse().withStatus(status)));

        Document page = render(get("/webhooks"), "en");

        assertThat(page.selectFirst("#webhooks-counts-unavailable").text()).contains(message);
        assertThat(row(page, "purge").select("td").eachText().subList(3, 7)).containsExactly("3", "21 min", "—", "—");
        assertThat(instanceRows(page)).contains("purge 13 0 40 ms");
    }

    @Test
    void withoutConfigurationTheApisComeFromTheMetrics() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/config")).willReturn(aResponse().withStatus(500)));
        metrics(METRICS);

        Document page = render(get("/webhooks"), "en");

        assertThat(page.selectFirst("#webhooks-config-unavailable").text()).startsWith("Configuration unavailable");
        assertThat(row(page, "purge").select("td").eachText().subList(1, 6)).containsExactly("—", "—", "3", "21 min", "1");
        assertThat(page.selectFirst("#webhooks-removed").select("td").eachText().subList(3, 5)).containsExactly("—", "—");
        assertThat(page.select("#webhooks-settings, #webhooks-unsupported")).isEmpty();
    }

    @Test
    void aProxyOlderThanTheWebhooksIsNotShownAsHavingNoApi() throws Exception {
        config("ENFORCE", "\"quarantine.enabled\":\"true\"");

        Document page = render(get("/webhooks"), "en");

        assertThat(page.selectFirst("#webhooks-unsupported").text()).contains("This proxy has no webhooks");
        assertThat(page.select("#webhooks-apis, #webhooks-blocks, #page .flash")).isEmpty();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | the proxy creates and sends no event",
        "fr | le proxy ne crée et n’envoie aucun événement"})
    void inObservationModeThePageSaysNothingIsSent(String language, String message) throws Exception {
        config("OBSERVE", APIS);
        metrics(METRICS);

        Document page = render(get("/webhooks"), language);

        assertThat(page.selectFirst("#webhooks-observing").text()).contains(message);
        assertThat(page.selectFirst("#webhooks-settings").text()).contains("OBSERVE");
    }

    @Test
    void theConfigurationPageLinksToTheScreenWithoutLeakingTheUrl() throws Exception {
        config("ENFORCE", APIS);

        Document page = render(get("/configuration"), "en");

        assertThat(page.select("#page a[href='/webhooks']").text()).isEqualTo("Delivery status");
        assertThat(page.text()).contains("https://purge.example.com/events").doesNotContain("s3cret");
    }
}
