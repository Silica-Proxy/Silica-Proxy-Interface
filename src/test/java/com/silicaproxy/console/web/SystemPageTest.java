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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** The throttling figures belong to one proxy instance : the page and the alert say so. */
class SystemPageTest extends ProxyPageTestSupport {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | No 429 received by this instance. | 0 host(s) suspended on this instance | Seen by the proxy instance that answered",
        "fr | Aucun 429 reçu par cette instance. | 0 hôte(s) suspendu(s) sur cette instance | Vu par l’instance du proxy qui a répondu"})
    void noThrottlingIsOnlyClaimedForTheInstanceThatAnswered(String language, String none, String suspended, String scope)
            throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/actuator/prometheus"))
                .willReturn(aResponse().withBody("silicaproxy_upstream_suspended_hosts 0.0\n")));

        Document page = render(get("/system"), language);

        assertThat(page.select("td.empty").text()).isEqualTo(none);
        assertThat(page.select("h2 .badge").text()).isEqualTo(suspended);
        assertThat(page.selectFirst("#throttling-scope").text()).startsWith(scope);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "en | 1 upstream host(s) suspended for throttling, seen by the proxy instance that answered",
        "fr | 1 hôte(s) amont suspendu(s) pour throttling, vu(s) par l’instance du proxy qui a répondu"})
    void theAlertNamesItsSource(String language, String alert) throws Exception {
        Document body = render(get("/dashboard/body").header("HX-Request", "true"), language);

        assertThat(body.select("#alerts a[href='/system']").eachText()).contains(alert);
    }
}
