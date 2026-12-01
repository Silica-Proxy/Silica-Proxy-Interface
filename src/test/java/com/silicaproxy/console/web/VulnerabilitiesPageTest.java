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

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.Test;

import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** Ingestion anomalies : the package actually blocked is the suspicious name@version, not the advisory's package. */
class VulnerabilitiesPageTest extends ProxyPageTestSupport {

    @Test
    void anomaliesShowTheBlockedPackageFirstAndAreNotFilteredByEcosystem() throws Exception {
        Element card = render(get("/vulnerabilities").param("eco", "pypi"), "en").select("div.card")
                .stream().filter(c -> c.select("h2").text().equals("Ingestion anomalies")).findFirst().orElseThrow();

        assertThat(card.select("thead th")).extracting(Element::text)
                .containsExactly("Advisory", "Blocked package@version", "Advisory package", "Detected");
        assertThat(card.select("tbody tr:eq(0) td:eq(1)").text()).isEqualTo("1.0.0 <");
        assertThat(card.select("tbody tr:eq(0) td:eq(2)").text()).isEqualTo("npm foo");
        // The anomaly's ecosystem is the WRONG outer advisory's : the list is never filtered on it.
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/vulnerabilities/anomalies"))
                .withoutQueryParam("ecosystem"));
    }

    @Test
    void theAdvisoryPageShowsRelatedIdentifiersAsLinksAndVersionsAsChipsNotJson() throws Exception {
        Document page = render(get("/vulnerabilities/GHSA-TEST"), "en");

        Element related = page.selectFirst("a.chip[href=https://nvd.nist.gov/vuln/detail/CVE-2099-1]");
        assertThat(related).isNotNull();
        assertThat(related.text()).isEqualTo("CVE-2099-1 ↗");
        assertThat(page.select("span.chip.mono").eachText()).contains("4.17.20");
        assertThat(page.select("#page pre.block").eachText()).noneMatch(t -> t.startsWith("["));
        assertThat(page.selectFirst("h1 .badge").text()).isEqualTo("HIGH · 7.4");
    }

    @Test
    void searchResultsShowTheSeverityLevel() throws Exception {
        Document page = render(get("/vulnerabilities").param("q", "lodash"), "en");

        assertThat(page.select("#page td .badge").eachText()).contains("HIGH · 7.4");
    }
}
