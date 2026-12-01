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

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The {@code /caches} page : cache sizes, the API cache by source, and the API cache search.
 */
class CachesPageTest extends ProxyPageTestSupport {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | Source | Allowed    | Blocked  | Expired  | OSV (live)",
        "fr | Source | Autorisées | Bloquées | Expirées | OSV (temps réel)"})
    void theBreakdownHeadersSayAllowedAndBlocked(String language, String source, String allowed, String blocked, String expired,
                                                 String osvLabel) throws Exception {
        Element breakdown = breakdownCard(render(get("/caches"), language));

        assertThat(breakdown.select("thead th")).extracting(Element::text).containsExactly(source, allowed, blocked, expired);
        assertThat(breakdown.select("tbody tr td")).extracting(Element::text).containsExactly(osvLabel, "8", "2", "2");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | allowed   | blocked",
        "fr | autorisée | bloquée"})
    void searchResultsCarryAnAllowedOrBlockedBadge(String language, String allowed, String blocked) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/caches/api-cache/entries")).willReturn(okJson("""
                [{"ecosystem":"npm","packageName":"lodash","version":"4.17.21","secure":true,"source":"OSV_LIVE","expiresAt":"%s"},
                 {"ecosystem":"npm","packageName":"lodash","version":"4.17.20","secure":false,"source":"DEPS_DEV","expiresAt":"%s"}]
                """.formatted(com.silicaproxy.console.ProxyStubs.NOW, com.silicaproxy.console.ProxyStubs.NOW))));

        Element results = searchCard(render(get("/caches").param("q", "lodash"), language)).selectFirst("table");

        assertThat(results.select("tbody tr")).hasSize(2);
        assertThat(results.select("tbody tr:eq(0) .badge.allow").text()).isEqualTo(allowed);
        assertThat(results.select("tbody tr:eq(1) .badge.block").text()).isEqualTo(blocked);
        assertThat(results.select("tbody a")).extracting(Element::text).containsExactly("lodash@4.17.21", "lodash@4.17.20");
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/caches/api-cache/entries")).withQueryParam("package", equalTo("lodash")));
    }

    @Test
    void onlyACachedAllowCanBeEvicted() throws Exception {
        // The proxy only deletes a cached ALLOW (MetadataCacheDao.deleteApiCacheAllow) : a cached block stays.
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/caches/api-cache/entries")).willReturn(okJson("""
                [{"ecosystem":"npm","packageName":"lodash","version":"4.17.21","secure":true,"source":"OSV_LIVE","expiresAt":"%s"},
                 {"ecosystem":"npm","packageName":"lodash","version":"4.17.20","secure":false,"source":"REGISTRY_DEPRECATION","expiresAt":"%s"}]
                """.formatted(com.silicaproxy.console.ProxyStubs.NOW, com.silicaproxy.console.ProxyStubs.NOW))));

        Element results = searchCard(render(get("/caches").param("q", "lodash"), "en")).selectFirst("table");

        assertThat(results.select("tbody tr:eq(0) form[action=/external-validation/evict]")).hasSize(1);
        assertThat(results.select("tbody tr:eq(1) form")).isEmpty();
        assertThat(results.select("tbody tr:eq(1) span[title]").attr("title")).contains("A cached block is never evicted");
    }

    @Test
    void withoutQueryThereIsNoResultTable() throws Exception {
        assertThat(searchCard(render(get("/caches"), "en")).select("table")).isEmpty();
    }

    @Test
    void aSearchWithoutResultSaysSo() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/caches/api-cache/entries")).willReturn(okJson("[]")));

        Element results = searchCard(render(get("/caches").param("q", "nothing"), "en")).selectFirst("table");

        assertThat(results.select("tbody tr")).hasSize(1);
        assertThat(results.selectFirst("td.empty").text()).isEqualTo("No entries.");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | Empty cache.",
        "fr | Cache vide."})
    void anEmptyCacheSaysSo(String language, String message) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/caches")).willReturn(okJson("""
                [{"table":"api_cache","label":"API verdicts","description":"d","total":0,"expired":0}]""")));
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/caches/api-cache/breakdown")).willReturn(okJson("[]")));

        Document page = render(get("/caches"), language);

        Element breakdown = breakdownCard(page);
        assertThat(breakdown.select("tbody tr")).hasSize(1);
        assertThat(breakdown.selectFirst("td.empty").text()).isEqualTo(message);
        assertThat(page.selectFirst(".grid.three .card").text()).contains("API verdicts", "0");
    }

    @Test
    void cacheSizesShowTheExpiredEntriesWhenTheCacheExpires() throws Exception {
        Document page = render(get("/caches"), "en");

        assertThat(page.select(".grid.three .card")).hasSize(2);
        assertThat(page.select(".grid.three .card").get(0).text()).contains("10", "2 expired, awaiting purge");
        assertThat(page.select(".grid.three .card").get(1).text()).contains("5").doesNotContain("expired,");
    }

    private static Element breakdownCard(Document page) {
        return page.select(".grid.two > .card").get(0);
    }

    private static Element searchCard(Document page) {
        return page.select(".grid.two > .card").get(1);
    }
}
