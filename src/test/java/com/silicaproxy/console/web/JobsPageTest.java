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

import static com.github.tomakehurst.wiremock.client.WireMock.absent;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The {@code /jobs} page : jobs, ShedLock locks, then the run history (latest 100 runs, optionally for one job).
 */
class JobsPageTest extends ProxyPageTestSupport {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | Only the latest 100 runs are shown",
        "fr | Seules les 100 dernières exécutions sont affichées"})
    void theHistorySaysOnlyTheLatest100RunsAreShown(String language, String message) throws Exception {
        Document page = render(get("/jobs"), language);

        assertThat(historyCard(page).text()).contains(message);
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/sync/runs"))
                .withQueryParam("limit", equalTo("100")).withQueryParam("job", absent()));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | Jobs | ShedLock locks   | Run history",
        "fr | Jobs | Verrous ShedLock | Historique des exécutions"})
    void theLocksComeFirstThenTheJobsAndTheHistory(String language, String jobs, String locks, String history) throws Exception {
        Document page = render(get("/jobs"), language);

        assertThat(page.select("#page .card > h2, #page .card > .card-head > h2"))
                .extracting(Element::ownText)
                .containsExactly(locks, jobs, history);
    }

    @Test
    void theJobFilterNamesTheJobAndLinksBackToAllJobs() throws Exception {
        Document page = render(get("/jobs").param("job", "osv-npm"), "en");

        Element history = historyCard(page);
        assertThat(history.selectFirst("h2").text()).isEqualTo("Run history · osv-npm");
        Element allJobs = history.selectFirst(".card-head a");
        assertThat(allJobs.text()).isEqualTo("All jobs");
        assertThat(allJobs.attr("href")).isEqualTo("/jobs");
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/sync/runs"))
                .withQueryParam("job", equalTo("osv-npm")).withQueryParam("limit", equalTo("100")));
    }

    @Test
    void withoutFilterThereIsNoLinkBackToAllJobs() throws Exception {
        Element history = historyCard(render(get("/jobs"), "en"));

        assertThat(history.selectFirst("h2").text()).isEqualTo("Run history");
        assertThat(history.select(".card-head a")).isEmpty();
        // The jobs table links each job to its filtered history.
        assertThat(render(get("/jobs"), "en").select("#page .card").get(1).select("a[href='/jobs?job=osv-npm']")).hasSize(1);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | No runs recorded.",
        "fr | Aucune exécution enregistrée."})
    void anEmptyHistorySaysSo(String language, String message) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/sync/runs")).willReturn(okJson("[]")));

        Element history = historyCard(render(get("/jobs"), language));

        assertThat(history.select("tbody tr")).hasSize(1);
        assertThat(history.selectFirst("tbody td.empty").text()).isEqualTo(message);
    }

    @Test
    void runsAreListedWithTheirStatus() throws Exception {
        Element history = historyCard(render(get("/jobs"), "en"));

        Element run = history.selectFirst("tbody tr");
        assertThat(run.text()).contains("osv-npm", "OSV_ZIP");
        assertThat(run.selectFirst(".badge.block").text()).isEqualTo("FAILED");
        assertThat(history.select("td.empty")).isEmpty();
    }

    private static Element historyCard(Document page) {
        return page.select("#page .card").last();
    }

    @Test
    void failedItemsOfARunAreABadgeInsideTheCellNotABadgeCell() throws Exception {
        Document page = render(get("/jobs"), "en");

        assertThat(page.select("td.badge")).isEmpty();
        assertThat(historyCard(page).select("td.num span.badge.block").eachText()).contains("1");
    }

    @Test
    void aJobThatRanWithoutHistorySaysTheProxyKeepsNone() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/sync/runs")).willReturn(okJson("[]")));

        Document page = render(get("/jobs").param("job", "gitops-sync"), "fr");

        assertThat(historyCard(page).text()).contains("Le proxy ne garde pas d’historique d’exécution pour « gitops-sync »");
    }
}
