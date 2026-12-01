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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

/**
 * The search box of the top bar opens the page matching what was typed.
 */
class SearchPageTest extends ProxyPageTestSupport {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "GHSA-ABCD-efgh-1234        | /vulnerabilities/GHSA-abcd-efgh-1234",
        "cve-2099-1                 | /vulnerabilities/CVE-2099-1",
        "10.0.0.1                   | /decisions?range=7d&client=10.0.0.1",
        "client:ci-runner           | /decisions?range=7d&client=ci-runner",
        "npm:lodash@4.17.20         | /packages/view?eco=npm&name=lodash&version=4.17.20",
        "pypi:requests==2.31.0      | /packages/view?eco=pypi&name=requests&version=2.31.0",
        "@scope/pkg@1.0.0           | /packages/view?eco=npm&name=@scope/pkg&version=1.0.0",
        "org.example:lib            | /packages/view?eco=maven&name=org.example:lib"})
    void whatWasTypedOpensTheMatchingPage(String query, String target) throws Exception {
        mvc.perform(get("/search").param("q", query).with(user("viewer").roles("VIEWER")))
                .andExpect(redirectedUrl(target));
    }

    @Test
    void anUnknownAdvisoryFallsBackToTheVulnerabilitySearch() throws Exception {
        PROXY.stubFor(com.github.tomakehurst.wiremock.client.WireMock.get(urlPathMatching("/api/admin/vulnerabilities/advisories/.*"))
                .willReturn(okJson("[]")));

        mvc.perform(get("/search").param("q", "CVE-1999-0001").with(user("viewer").roles("VIEWER")))
                .andExpect(redirectedUrl("/vulnerabilities?q=CVE-1999-0001"));
    }

    @Test
    void aBareNameOpensTheOnlyEcosystemWhereItWasRequested() throws Exception {
        PROXY.stubFor(com.github.tomakehurst.wiremock.client.WireMock.get(urlPathEqualTo("/api/admin/audit/versions"))
                .willReturn(okJson("[]")));
        PROXY.stubFor(com.github.tomakehurst.wiremock.client.WireMock.get(urlPathEqualTo("/api/admin/audit/versions"))
                .withQueryParam("ecosystem", equalTo("pypi"))
                .willReturn(okJson("[{\"version\":\"2.0\",\"hits\":1,\"lastVerdict\":\"ALLOW\",\"lastSource\":\"API_CACHE\"}]")));

        mvc.perform(get("/search").param("q", "requests").with(user("viewer").roles("VIEWER")))
                .andExpect(redirectedUrl("/packages/view?eco=pypi&name=requests"));
    }

    @Test
    void aBareNameSeenInSeveralEcosystemsLetsTheUserChoose() throws Exception {
        mvc.perform(get("/search").param("q", "left-pad").with(user("viewer").roles("VIEWER")))
                .andExpect(redirectedUrl("/packages?eco=&name=left-pad"));
    }

    @Test
    void theGlobalEcosystemFilterIsUsedForABareName() throws Exception {
        mvc.perform(get("/search").param("q", "left-pad").cookie(new jakarta.servlet.http.Cookie(Ecosystems.COOKIE, "npm"))
                        .with(user("viewer").roles("VIEWER")))
                .andExpect(redirectedUrl("/packages/view?eco=npm&name=left-pad"));
    }

    @Test
    void packageSuggestionsAreTheDistinctNamesRequestedRecently() throws Exception {
        mvc.perform(get("/packages/suggest").param("eco", "npm").param("q", "left").with(user("viewer").roles("VIEWER")))
                .andExpect(content().json("[\"left-pad\"]"));
        PROXY.verify(com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor(urlPathEqualTo("/api/admin/audit/distinct"))
                .withQueryParam("pattern", equalTo("left*")).withQueryParam("ecosystem", equalTo("npm")));
    }

    @Test
    void tooShortAPrefixSuggestsNothing() throws Exception {
        mvc.perform(get("/packages/suggest").param("eco", "npm").param("q", "l").with(user("viewer").roles("VIEWER")))
                .andExpect(content().json("[]"));
    }
}
