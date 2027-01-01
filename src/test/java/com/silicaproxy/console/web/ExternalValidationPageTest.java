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

import java.util.Map;
import java.util.stream.Collectors;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** Each service card says whether the proxy still runs it ; verdicts of the others are marked as ignored. */
class ExternalValidationPageTest extends ProxyPageTestSupport {

    private static final String NOW = com.silicaproxy.console.ProxyStubs.NOW;

    private static String calls(Document page, String service) {
        return page.select("div.grid.three > div.card").stream().filter(c -> c.select("h2").text().equals(service))
                .findFirst().orElseThrow().select("dl.props > dd").last()
                .children().eachText().stream().collect(Collectors.joining(" "));
    }

    @Test
    void theCallsComeFromTheDatabaseNotFromTheInstanceScraped() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/actuator/prometheus")).willReturn(aResponse().withBody(
                "silicaproxy_external_validation_calls_total{result=\"ALLOWED\",service=\"scanner\",type=\"async\"} 99.0\n")));
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/summary")).willReturn(okJson("""
                {"rows":[{"service":"scanner","mode":"ASYNC","result":"TRIGGERED","count":4},
                  {"service":"scanner","mode":"SYNC","result":"ERROR","count":25},
                  {"service":"scanner","mode":"UNKNOWN","result":"BLOCKED","count":1},
                  {"service":"seen-only-in-calls","mode":"SYNC","result":"ALLOWED","count":1}]}""")));

        Document page = render(get("/external-validation"), "en");

        assertThat(calls(page, "scanner")).isEqualTo("BLOCKED 1 ERROR 25 TRIGGERED 4");
        assertThat(calls(page, "seen-only-in-calls")).isEqualTo("ALLOWED 1");
        assertThat(page.select(".grid.three dt").eachText()).contains("Calls (24h)");
        assertThat(page.select(".grid.three .badge.outline").eachText()).contains("ASYNC / SYNC");
        assertThat(page.html()).doesNotContain("??");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "502 | unknown: this proxy does not count them (HTTP 502), update it.",
        "503 | unknown: "})
    void withoutSummaryTheCallsAreUnknownNotZero(int status, String message) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/summary")).willReturn(aResponse().withStatus(status)));

        assertThat(calls(render(get("/external-validation"), "en"), "scanner")).startsWith(message.strip());
    }

    @Test
    void eachServiceShowsItsStateOnTheProxy() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/config")).willReturn(okJson("""
                {"properties":{"external-validation.services.scanner.enabled":"true","external-validation.services.scanner.mode":"ASYNC",
                  "external-validation.services.off.enabled":"false","external-validation.services.off.mode":"SYNC",
                  "external-validation.services.info.enabled":"true","external-validation.services.info.blocking":"false",
                  "external-validation.services.info.mode":"SYNC",
                  "external-validation.services.fresh.enabled":"true","external-validation.services.fresh.mode":"SYNC"}}""")));
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/blocked-counts")).willReturn(okJson("""
                [{"service":"scanner","count":1},{"service":"oldscanner","count":2}]""")));
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/verdicts")).willReturn(okJson("""
                [{"service":"scanner","ecosystem":"npm","packageName":"a","version":"1","reason":"r","createdAt":"%s"},
                 {"service":"oldscanner","ecosystem":"npm","packageName":"b","version":"1","reason":"r","createdAt":"%s"}]
                """.formatted(NOW, NOW))));

        Document page = render(get("/external-validation"), "en");

        Map<String, String> states = page.select("div.grid.three > div.card").stream()
                .filter(c -> c.selectFirst("h2") != null)
                .collect(Collectors.toMap(c -> c.selectFirst("h2").text(),
                        c -> c.select(".card-head .badge:not(.outline)").text()));
        // A configured service without any data yet ("fresh") is listed too.
        assertThat(states).containsEntry("scanner", "active").containsEntry("off", "disabled")
                .containsEntry("info", "non-blocking").containsEntry("oldscanner", "removed").containsEntry("fresh", "active");

        Element verdicts = page.select("div.card").stream()
                .filter(c -> c.select("h2").text().equals("Permanent BLOCKED verdicts")).findFirst().orElseThrow();
        assertThat(verdicts.select("tbody tr:eq(0) .badge.muted")).isEmpty();
        assertThat(verdicts.select("tbody tr:eq(1)").hasClass("muted")).isTrue();
        assertThat(verdicts.select("tbody tr:eq(1) .badge.muted").text()).isEqualTo("ignored by the proxy");
    }
}
