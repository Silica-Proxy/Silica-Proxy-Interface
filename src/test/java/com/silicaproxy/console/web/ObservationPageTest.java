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
import com.silicaproxy.console.ProxyStubs;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * A proxy in observation mode : its blocks are only recorded, the packages are downloaded. Without {@link #observe()} the
 * stubs answer like a proxy that does not have this mode.
 */
class ObservationPageTest extends ProxyPageTestSupport {

    private static void observe() {
        ProxyStubs.installObservation(PROXY);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/decisions", "/observation", "/packages", "/policies", "/vulnerabilities", "/external-validation",
        "/caches", "/jobs", "/configuration", "/system"})
    void everyPageSaysThatTheProxyDoesNotProtect(String path) throws Exception {
        observe();

        assertThat(render(get(path), "en").selectFirst(".observing").text()).contains("the proxy does not protect");
        assertThat(render(get(path), "fr").selectFirst(".observing").text()).contains("le proxy ne protège pas");
    }

    @Test
    void anOlderProxyHasNoBannerAndAnEmptyObservationPage() throws Exception {
        assertThat(render(get("/observation"), "en").select(".observing")).isEmpty();

        Document body = render(get("/observation/body"), "en");

        assertThat(body.text()).contains("Mode unknown").contains("No block was observed in this period.");
        assertThat(body.select(".incident, #purge, .todo")).isEmpty();
        PROXY.verify(0, getRequestedFor(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("verdict", matching("WOULD_.*")));
    }

    @Test
    void theScreenLoadsItsFiguresForTheChosenPeriodAndEcosystem() throws Exception {
        Document page = render(get("/observation").param("range", "7d").param("eco", "npm"), "en");

        assertThat(page.selectFirst("#observation-body").attr("hx-get")).isEqualTo("/observation/body?range=7d&eco=npm");
        assertThat(page.select(".segmented a.active").eachText()).containsExactly("npm", "7d");
        assertThat(page.selectFirst(".sidebar a.active").text()).isEqualTo("Observation");
        assertThat(render(get("/observation"), "en").selectFirst("#observation-body").attr("hx-get")).contains("range=30d");
    }

    @Test
    void malwareComesFirstAsAnIncident() throws Exception {
        observe();

        Document body = render(get("/observation/body"), "en");

        Element incident = body.selectFirst("#observation-body > *");
        assertThat(incident.className()).isEqualTo("incident");
        assertThat(incident.select("tbody tr")).hasSize(1);
        assertThat(incident.selectFirst("tbody tr").text()).contains("evil", "6.6.6", "ci-runner");
        assertThat(incident.selectFirst("a[href=/vulnerabilities/MAL-2026-1]")).isNotNull();
    }

    @Test
    void thePurgeListHasDistinctVersionsAndNoDownloadThatWasOnlyWaiting() throws Exception {
        observe();

        for (String language : new String[]{"en", "fr"}) {
            Document body = render(get("/observation/body"), language);

            assertThat(body.text()).doesNotContain("??");
            assertThat(body.select("#purge tbody tr td:nth-child(2)").eachText()).containsExactly("evil", "fresh-pkg", "refused-pkg");
            assertThat(body.selectFirst("#purge tbody tr:nth-child(2)").text()).contains("2.0.0", "ci-runner, laptop-7");
            assertThat(body.select(".flash.warning")).isEmpty();
            assertThat(body.select(".todo li")).hasSize(5);
        }
    }

    @Test
    void waitingDownloadsAreKeptApartFromRefusedOnes() throws Exception {
        observe();

        Document body = render(get("/observation/body"), "en");

        assertThat(body.select(".kpi").eachText()).anyMatch(t -> t.contains("Would have waited (429) 2") && t.contains("not refused packages"));
        assertThat(body.select("a.bar-row").eachAttr("href")).containsExactly(
                "/decisions?range=30d&verdict=WOULD_BLOCK&source=REGISTRY_QUARANTINE&eco=",
                "/decisions?range=30d&verdict=WOULD_BLOCK&source=PUBLIC_VULN_MALWARE&eco=",
                "/decisions?range=30d&verdict=WOULD_RETRY&source=EXTERNAL_VALIDATION_PENDING&eco=");
    }

    @Test
    void aListCutByTheCapSaysSo() throws Exception {
        observe();
        endlessDecisions();

        Document body = render(get("/observation/body"), "en");

        assertThat(body.selectFirst("#purge .flash.warning").text()).startsWith("Truncated list: only the newest 5,000 decisions");
    }

    @Test
    void thePurgeListIsExportedWithFormulasNeutralised() throws Exception {
        observe();

        MockHttpServletResponse response = mvc.perform(get("/observation/purge.csv").with(user("viewer").roles("VIEWER"))).andReturn().getResponse();

        assertThat(response.getHeader("Content-Disposition")).contains("silicaproxy-purge-list.csv");
        assertThat(response.getContentAsString(StandardCharsets.UTF_8).lines().toList())
                .hasSize(4)
                .satisfies(lines -> {
                    assertThat(lines.get(1)).startsWith("npm,evil,6.6.6,true,PUBLIC_VULN_MALWARE,");
                    assertThat(lines.get(2)).startsWith("npm,fresh-pkg,2.0.0,false,REGISTRY_QUARANTINE,'=too young,false,2,");
                    assertThat(lines.get(3)).startsWith("npm,refused-pkg,3.0.0,false,EXTERNAL_VALIDATION_PENDING,Scan pending,true,1,");
                });
    }

    @Test
    void aProxyErrorIsShownWithARetry() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/audit/summary")).willReturn(WireMock.aResponse().withStatus(503)));

        assertThat(render(get("/observation/body"), "en").selectFirst(".flash.error a").attr("href")).isEqualTo("/observation?range=30d&eco=");
    }

    @ParameterizedTest
    @CsvSource({"WOULD_BLOCK, WOULD BLOCK, would, Would block (observed)", "WOULD_RETRY, WOULD 429, would-retry, Would 429 (observed)"})
    void observedDecisionsHaveTheirOwnFilterChipAndBadge(String verdict, String badge, String tone, String label) throws Exception {
        observe();

        Document page = render(get("/decisions").param("verdict", verdict), "en");

        assertThat(page.selectFirst("#f-verdict option[selected]").text()).isEqualTo(label);
        assertThat(page.selectFirst(".active-filters .chip").text()).contains(label);
        assertThat(page.select("#rows-body tr.clickable td:nth-child(5) .badge")).isNotEmpty().allSatisfy(b -> {
            assertThat(b.text()).isEqualTo(badge);
            assertThat(b.classNames()).contains(tone).doesNotContain("block", "retry");
        });
    }

    @Test
    void theLiveModeKeepsTheObservedFilterAndBadge() throws Exception {
        observe();

        String html = mvc.perform(get("/decisions/live").param("after", "1700000000000000_1").param("verdict", "WOULD_BLOCK")
                .with(user("viewer").roles("VIEWER"))).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);

        assertThat(html).contains("WOULD BLOCK").contains("verdict=WOULD_BLOCK").doesNotContain(">BLOCK<");
    }

    @Test
    void theDecisionDetailsSayThePackageWasDownloaded() throws Exception {
        observe();

        Document block = render(get("/decisions/12").param("ts", ProxyStubs.NOW), "en");
        Document retry = render(get("/decisions/11").param("ts", ProxyStubs.NOW), "en");

        assertThat(block.selectFirst(".verdict-banner.would").text()).startsWith("WOULD BLOCK — downloaded");
        assertThat(block.text()).contains("the client would have got a 403");
        assertThat(retry.selectFirst(".verdict-banner.would-retry").text()).startsWith("WOULD 429 — downloaded");
        assertThat(retry.text()).contains("the package itself was not refused");
    }

    @Test
    void theDecisionExportTellsTheTwoObservedOutcomesApart() throws Exception {
        observe();

        String csv = mvc.perform(get("/decisions/export.csv").param("verdict", "WOULD_RETRY").with(user("viewer").roles("VIEWER")))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);

        assertThat(csv.lines().toList().getFirst()).endsWith(",validation_at,outcome");
        assertThat(csv.lines().toList().get(1)).contains(",WOULD_BLOCK,EXTERNAL_VALIDATION_PENDING,").endsWith(",WOULD_RETRY");
    }

    @Test
    void theDashboardShowsTheObservedBlocks() throws Exception {
        observe();

        Document body = render(get("/dashboard/body"), "en");

        assertThat(body.selectFirst(".kpi.would").text()).contains("Would be refused 3").contains("2 would have waited (429)");
        assertThat(body.selectFirst("canvas").attr("data-chart")).contains("\"color\":\"would\"");
        assertThat(body.selectFirst("#observed").text()).contains("fresh-pkg", "Quarantine", "Malware");
    }

    @Test
    void theDashboardOfAProxyThatEnforcesKeepsItsLook() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/config"))
                .willReturn(okJson("{\"properties\":{\"enforcement.mode\":\"ENFORCE\"}}")));

        Document body = render(get("/dashboard/body"), "en");

        assertThat(body.select(".kpi")).hasSize(5);
        assertThat(body.select(".flash.error")).as("the error fragment is not sent with the figures").isEmpty();
        assertThat(body.select(".kpi.would, #observed")).isEmpty();
        assertThat(body.selectFirst("canvas").attr("data-chart")).doesNotContain("would");
    }

    @Test
    void thePackagePageAdvisesForAVersionThatWasDownloaded() throws Exception {
        observe();
        seen("REGISTRY_QUARANTINE", "too young");

        Document page = render(get("/packages/view").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0"), "en");

        assertThat(page.select(".chip .badge.would").text()).isEqualTo("WOULD BLOCK");
        assertThat(page.selectFirst(".verdict-banner.would").text()).startsWith("WOULD BLOCK — downloaded");
        assertThat(page.select(".advice li").eachText())
                .anyMatch(t -> t.startsWith("This version was downloaded") && t.contains("Purge it"))
                .anyMatch(t -> t.startsWith("With enforcement on, it would be refused until"));
    }

    @Test
    void theAdviceForADownloadedMalwareIsAnIncident() throws Exception {
        observe();
        seen("PUBLIC_VULN_MALWARE", "Known malware MAL-2026-1");

        Document advice = render(get("/packages/advice").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0"), "en");

        assertThat(advice.select(".advice li")).hasSize(1);
        assertThat(advice.selectFirst(".advice li.tone-malware").text()).startsWith("Malicious package (MAL-2026-1) really downloaded");
    }

    @Test
    void theAdviceForAWaitingDownloadDoesNotAskToRetryNorToPurge() throws Exception {
        observe();
        seen("EXTERNAL_VALIDATION_PENDING", "Scan pending");

        Document advice = render(get("/packages/advice").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0"), "en");

        assertThat(advice.text()).contains("the package itself was not refused").doesNotContain("retry in", "must retry", "Purge");
    }

    @Test
    void anObservedCacheBlockIsShownAsABlockingStep() throws Exception {
        observe();
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/packages/search")).willReturn(okJson("""
                {"companyPolicies":[],"publicVulnerabilities":[],"apiCacheEntries":[]}""")));
        seen("API_CACHE", "GHSA-x");

        Document page = render(get("/packages/view").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0"), "en");

        assertThat(page.selectFirst("ol.steps li.decisive > span > .badge").text()).isEqualTo("✗");
    }

    @Test
    void theSimulatorSaysWhatARuleWouldLift() throws Exception {
        observe();
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/audit/distinct")).willReturn(okJson("""
                [{"packageName":"fresh-pkg","version":"2.0.0","lastVerdict":"WOULD_BLOCK","lastSource":"REGISTRY_QUARANTINE","hits":7,"clients":["ci"]}]
                """)));
        PROXY.stubFor(WireMock.post("/api/policies/simulate").willReturn(okJson("""
                {"decision":"ALLOWED","matchingRules":[{"packageName":"fresh-*","versionPattern":"*","policyAction":"ALLOW","reason":"x",
                  "specificity":2,"wins":true}]}""")));

        Document result = render(post("/policies/simulate").with(csrf()).param("simEco", "npm").param("replay", "true")
                .param("yaml", "rules:\n  - package: \"fresh-*\"\n    version: \"*\"\n    action: allow\n    reason: x\n"), "en");

        assertThat(result.selectFirst(".flash.info").text()).contains("nothing is blocked today");
        assertThat(result.selectFirst(".kpi.would").text()).startsWith("Would no longer be refused 1");
        assertThat(result.selectFirst(".kpi.allow .value").text()).isEqualTo("0");
    }

    /** Pages that always announce a next one, each with a thousand decisions. */
    private static void endlessDecisions() {
        String row = """
                {"id":1,"timestamp":"%s","packageName":"p","packageVersion":"1","ecosystem":"npm","decisionSource":"REGISTRY_QUARANTINE",
                 "verdict":"WOULD_BLOCK","executionTimeMs":1}""".formatted(ProxyStubs.NOW);
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("verdict", equalTo("WOULD_BLOCK"))
                .willReturn(okJson("{\"rows\":[" + String.join(",", java.util.Collections.nCopies(1000, row)) + "],\"nextCursor\":\"1_1\"}")));
    }

    private static void seen(String source, String reason) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/audit/versions")).willReturn(okJson("""
                [{"version":"1.3.0","hits":2,"lastSeen":"%s","lastVerdict":"WOULD_BLOCK","lastSource":"%s","lastReason":"%s"}]
                """.formatted(ProxyStubs.NOW, source, reason))));
    }
}
