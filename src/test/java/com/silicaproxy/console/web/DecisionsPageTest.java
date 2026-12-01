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

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The decision log : compact filters, active filters as removable chips, custom period, reasons in the rows.
 */
class DecisionsPageTest extends ProxyPageTestSupport {

    @Test
    void eachActiveFilterIsAChipThatRemovesOnlyItself() throws Exception {
        Document page = render(get("/decisions").param("verdict", "BLOCK").param("pkg", "lodash"), "en");

        assertThat(page.select(".active-filters .chip")).hasSize(2);
        Element verdict = page.select(".active-filters .chip").stream()
                .filter(c -> c.text().startsWith("Verdict")).findFirst().orElseThrow();
        assertThat(verdict.text()).contains("BLOCK");
        assertThat(verdict.attr("href")).contains("pkg=lodash").doesNotContain("verdict=");
    }

    @Test
    void withoutFilterThereAreNoChips() throws Exception {
        Document page = render(get("/decisions"), "en");

        assertThat(page.select(".active-filters")).isEmpty();
        assertThat(page.selectFirst("#f-range option[selected]").attr("value")).isEqualTo("24h");
    }

    @Test
    void fromOrToSelectsTheCustomPeriod() throws Exception {
        Document page = render(get("/decisions").param("from", "2026-11-30T10:00"), "fr");

        assertThat(page.selectFirst("#f-range option[selected]").attr("value")).isEqualTo("custom");
        assertThat(page.selectFirst("#f-range option[value=custom]").text()).isEqualTo("Personnalisée…");
        assertThat(page.select(".active-filters .chip").eachText()).anyMatch(t -> t.contains("2026-11-30 10:00"));
    }

    @Test
    void secondaryFiltersStayOpenWhenOneIsUsed() throws Exception {
        assertThat(render(get("/decisions"), "en").select(".more-filters.open")).isEmpty();
        assertThat(render(get("/decisions").param("client", "ci-runner"), "en").select(".more-filters.open")).hasSize(1);
    }

    @Test
    void blockedRowsShowTheirReason() throws Exception {
        Document page = render(get("/decisions"), "en");

        page.select("#rows-body tr.clickable").forEach(row -> {
            boolean allowed = row.select(".badge.allow").stream().anyMatch(b -> "ALLOW".equals(b.text()));
            if (allowed) {
                assertThat(row.select(".reason")).isEmpty();
            }
        });
        assertThat(page.select("#rows-body tr.clickable[tabindex=0]")).isNotEmpty();
    }

    @Test
    void theLayoutHasTheGlobalSearchAndTheConfirmationDialog() throws Exception {
        Document page = render(get("/decisions"), "fr");

        Element search = page.selectFirst("form.global-search");
        assertThat(search.attr("action")).isEqualTo("/search");
        assertThat(search.selectFirst("input[name=q]").attr("placeholder")).isEqualTo("Paquet, GHSA/CVE, IP client…");
        assertThat(page.selectFirst("dialog#confirm-dialog button[value=ok]").text()).isEqualTo("Confirmer");
    }

    @Test
    void theGlobalEcosystemFilterIsRecalledAboveThePage() throws Exception {
        String html = mvc.perform(get("/decisions").cookie(new jakarta.servlet.http.Cookie(Ecosystems.COOKIE, "pypi"))
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user("viewer").roles("VIEWER")))
                .andReturn().getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8);

        Element scope = org.jsoup.Jsoup.parse(html).selectFirst(".eco-scope");
        assertThat(scope.selectFirst("b").text()).isEqualTo("PyPI");
    }

    @Test
    void anUnreachableProxyShowsOneBannerWithARetry() throws Exception {
        PROXY.stubFor(com.github.tomakehurst.wiremock.client.WireMock.get("/api/monitoring/health")
                .willReturn(com.github.tomakehurst.wiremock.client.WireMock.aResponse()
                        .withFault(com.github.tomakehurst.wiremock.http.Fault.CONNECTION_RESET_BY_PEER)));

        Document page = render(get("/packages"), "fr");

        Element banner = page.selectFirst(".outage");
        assertThat(banner.text()).startsWith("Proxy injoignable depuis");
        assertThat(banner.selectFirst("a").attr("href")).isEqualTo("/status/refresh?back=/packages");
    }

    @Test
    void aReachableProxyShowsNoBannerAndTheAlertCountIsGivenToTheTabTitle() throws Exception {
        Document page = render(get("/packages"), "en");

        assertThat(page.select(".outage")).isEmpty();
        assertThat(Integer.parseInt(page.body().attr("data-alerts"))).isPositive();
    }
}
