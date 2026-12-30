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

package com.silicaproxy.console.ui;

import com.github.tomakehurst.wiremock.client.MappingBuilder;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Response;
import com.microsoft.playwright.assertions.LocatorAssertions;
import com.silicaproxy.console.ProxyStubs;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.serverError;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/** The proxy fails while the page is already open : the page stays usable, and recovers with the proxy. */
class ProxyFailureUiTest extends BrowserTestSupport {

    private static MappingBuilder decisions(String cursor) {
        return get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam(cursor, matching(".+"));
    }

    private static String onePage(String packageName) {
        return """
                {"rows":[{"id":9,"timestamp":"%s","packageName":"%s","packageVersion":"1.0.0","ecosystem":"npm",
                  "decisionSource":"API_CACHE","verdict":"ALLOW","executionTimeMs":4,"clientIp":"10.0.0.1"}],"nextCursor":null}"""
                .formatted(ProxyStubs.NOW, packageName);
    }

    private Locator rows() {
        return page.locator("#rows-body tr.clickable");
    }

    @ParameterizedTest
    @CsvSource({"/,#dashboard-body", "/observation,#observation-body"})
    void figuresThatCannotBeLoadedGiveAnErrorInThePageWithARetry(String path, String body) {
        PROXY.stubFor(get(urlPathEqualTo("/api/admin/audit/summary")).willReturn(serverError()));
        openAs("viewer", path);
        assertThat(page.locator(body + ".flash.error")).isVisible();
        assertThat(page.locator(".sidebar")).hasCount(1);

        ProxyStubs.install(PROXY);
        page.locator(body).getByText("Retry").click();

        assertThat(page.locator(body + " .kpi").first()).isVisible();
        assertThat(page.locator(".flash.error")).hasCount(0);
    }

    @Test
    void theLiveModeKeepsItsRowsAndResumesWithTheProxy() {
        PROXY.stubFor(decisions("after").willReturn(serverError()));
        openAs("viewer", "/decisions?live=1");
        Response failed = page.waitForResponse(r -> r.url().contains("/decisions/live"), () -> { });
        assertThat(failed.status()).isEqualTo(502);
        assertThat(rows()).hasCount(3);
        assertThat(page.locator(".sidebar")).hasCount(1);

        PROXY.stubFor(decisions("after").willReturn(okJson(onePage("back-again"))));

        assertThat(rows().first()).containsText("back-again", new LocatorAssertions.ContainsTextOptions().setTimeout(15_000));
    }

    @Test
    void aFailedLoadMoreKeepsTheTableAndCanBeTriedAgain() {
        PROXY.stubFor(decisions("before").willReturn(serverError()));
        openAs("viewer", "/decisions");
        page.waitForResponse(r -> r.url().contains("before="), () -> button("Load more").click());
        assertThat(rows()).hasCount(3);
        assertThat(page.locator(".sidebar")).hasCount(1);

        PROXY.stubFor(decisions("before").willReturn(okJson(onePage("older-pkg"))));
        button("Load more").click();

        assertThat(rows()).hasCount(4);
    }
}
