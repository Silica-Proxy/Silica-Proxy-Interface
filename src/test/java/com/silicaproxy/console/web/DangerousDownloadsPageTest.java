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

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.absent;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** The {@code /downloads/dangerous} page : what came in, and whether an empty list can be trusted. */
class DangerousDownloadsPageTest extends ProxyPageTestSupport {

    private static final String API = "/api/admin/downloads/dangerous";
    private static final String NOW = com.silicaproxy.console.ProxyStubs.NOW;

    private void stubEmpty(boolean active, String reason, String lastMalware, String lastFull) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo(API)).willReturn(okJson("""
                {"analysis":{"active":%s,"inactiveReason":%s,"lookbackDays":90,"lastMalwareAnalysisAt":%s,"lastFullAnalysisAt":%s},
                 "from":"%s","to":"%s","rows":[],"truncated":false}""".formatted(active, quoted(reason), quoted(lastMalware),
                quoted(lastFull), NOW, NOW))));
    }

    private static String quoted(String value) {
        return value == null ? "null" : "\"" + value + "\"";
    }

    @Test
    void theMalwareComesFirstWithItsLinks() throws Exception {
        Document page = render(get("/downloads/dangerous"), "en");

        Element evil = page.selectFirst("tbody tr");
        assertThat(evil.select(".badge.malware")).hasSize(1);
        assertThat(evil.select("a[href^=/packages/view]").attr("href")).contains("eco=npm", "acme/evil", "version=6.6.6");
        assertThat(evil.select("a[href^=/vulnerabilities/]")).extracting(a -> a.attr("href"))
                .containsExactly("/vulnerabilities/MAL-2026-1", "/vulnerabilities/GHSA-TEST");
        assertThat(evil.select("a[href*=client]")).hasSize(5);
        assertThat(evil.text()).contains("28", "ci-runner", "and 2 more");
        assertThat(page.select("tbody tr:eq(1) .badge.malware")).isEmpty();
        assertThat(page.select("#analysis-inactive, #analysis-pending")).isEmpty();
        assertThat(page.text()).contains("not necessarily notified");
        PROXY.verify(getRequestedFor(urlPathEqualTo(API)).withQueryParam("from", absent())
                .withHeader("Authorization", equalTo("Bearer test-audit-key")));
    }

    @Test
    void theFiltersAreSentToTheProxy() throws Exception {
        render(get("/downloads/dangerous").param("eco", "pypi").param("malwareOnly", "true").param("range", "7d"), "en");

        PROXY.verify(getRequestedFor(urlPathEqualTo(API)).withQueryParam("ecosystem", equalTo("pypi"))
                .withQueryParam("malwareOnly", equalTo("true")).withQueryParam("from", matching(".+Z")));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | OBSERVATION_MODE  | observation mode   | does not mean that all is well",
        "en | NO_SUBSCRIBED_API | at least one active webhook API | does not mean that all is well",
        "fr | OBSERVATION_MODE  | mode observation   | ne veut pas dire que tout va bien"})
    void anInactiveAnalysisIsSaid(String language, String reason, String why, String meaning) throws Exception {
        stubEmpty(false, reason, NOW, NOW);

        Document page = render(get("/downloads/dangerous"), language);

        assertThat(page.select("#analysis-inactive").text()).contains(why, meaning);
        assertThat(page.select("td.empty").text()).doesNotContain("✓");
    }

    @Test
    void anAnalysisNotCompleteYetIsSaid() throws Exception {
        stubEmpty(true, null, null, null);
        assertThat(render(get("/downloads/dangerous"), "en").select("#analysis-pending").text()).contains("has not run yet");

        stubEmpty(true, null, NOW, null);
        Document page = render(get("/downloads/dangerous"), "en");
        assertThat(page.select("#analysis-pending").text()).contains("Only malware has been checked");
        assertThat(page.select("td.empty").text()).doesNotContain("✓");
    }

    @Test
    void anEmptyListIsGoodNewsOnlyAfterACompleteAnalysis() throws Exception {
        stubEmpty(true, null, NOW, NOW);

        assertThat(render(get("/downloads/dangerous"), "en").select("td.empty").text()).startsWith("✓");
    }

    @ParameterizedTest
    @ValueSource(ints = {404, 502})
    void anOlderProxyGivesAClearMessage(int answer) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo(API)).willReturn(aResponse().withStatus(answer)));

        Document page = render(get("/downloads/dangerous"), "en");

        assertThat(page.select(".flash.warning").text()).contains("probably too old");
        assertThat(page.select("main table")).isEmpty();
    }
}
