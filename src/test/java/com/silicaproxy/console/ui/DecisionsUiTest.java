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

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.assertions.LocatorAssertions;
import com.silicaproxy.console.ProxyStubs;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class DecisionsUiTest extends BrowserTestSupport {

    private static final Pattern DRAWER_LINK = Pattern.compile("[?&]decision=3&ts=");

    private Locator row(String packageName) {
        return page.locator("#rows-body tr.clickable").filter(new Locator.FilterOptions().setHasText(packageName));
    }

    private Locator drawer() {
        return page.locator("#drawer .drawer");
    }

    @Test
    void aClickOpensTheDetailsAndEscapeClosesThem() {
        openAs("viewer", "/decisions");
        row("left-pad").click();

        assertThat(drawer()).containsText("left-pad@1.3.0");
        assertThat(drawer()).isFocused();
        assertThat(page).hasURL(DRAWER_LINK);
        // The advice is loaded by a second request, from inside the drawer.
        assertThat(drawer().locator(".advice-slot")).hasCount(0);

        page.keyboard().press("Escape");

        assertThat(drawer()).hasCount(0);
        assertThat(page).not().hasURL(DRAWER_LINK);
    }

    @Test
    void theKeyboardOpensARowAndGetsTheFocusBack() {
        openAs("viewer", "/decisions");
        row("left-pad").focus();
        page.keyboard().press("Enter");
        assertThat(drawer()).isFocused();

        page.keyboard().press("Escape");

        assertThat(row("left-pad")).isFocused();
    }

    @Test
    void theFocusStaysInsideTheOpenDrawer() {
        openAs("viewer", "/decisions");
        row("left-pad").click();
        assertThat(drawer()).isFocused();
        assertThat(drawer().locator(".advice-slot")).hasCount(0);

        page.keyboard().press("Shift+Tab");
        assertThat(button("Copy link")).isFocused();
        page.keyboard().press("Tab");
        assertThat(drawer().locator(".close")).isFocused();
    }

    @Test
    void theCopiedLinkReopensTheDetails() {
        context.grantPermissions(List.of("clipboard-read", "clipboard-write"));
        openAs("viewer", "/decisions");
        row("left-pad").click();
        assertThat(page).hasURL(DRAWER_LINK);
        button("Copy link").click();
        assertThat(button("✓ Link copied")).isVisible();
        String link = (String) page.evaluate("() => navigator.clipboard.readText()");

        page.navigate("/jobs");
        page.navigate(link);

        assertThat(drawer()).containsText("left-pad@1.3.0");
    }

    @Test
    void loadMoreAppendsTheNextPage() {
        PROXY.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("before", matching(".+"))
                .willReturn(okJson(onePage("older-pkg"))));
        openAs("viewer", "/decisions");
        assertThat(page.locator("#rows-body tr.clickable")).hasCount(3);

        button("Load more").click();

        assertThat(page.locator("#rows-body tr.clickable")).hasCount(4);
        assertThat(page.locator("#rows-body tr.clickable").last()).containsText("older-pkg");
        assertThat(button("Load more")).hasCount(0);
    }

    @Test
    void theLiveModeAddsTheNewDecisionsOnTop() {
        PROXY.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("after", matching(".+"))
                .willReturn(okJson(onePage("fresh-pkg"))));
        openAs("viewer", "/decisions?live=1");

        // Polled every 5 seconds.
        assertThat(page.locator("#rows-body tr.fresh").first())
                .containsText("fresh-pkg", new LocatorAssertions.ContainsTextOptions().setTimeout(15_000));
        assertThat(page.locator("#rows-body tr").first()).containsText("fresh-pkg");
        assertThat(page.locator("#live-poller")).hasCount(1);
    }

    @Test
    void theDatesOnlyShowForACustomPeriod() {
        openAs("viewer", "/decisions");
        assertThat(page.getByLabel("From")).isHidden();
        assertThat(page.getByLabel("From")).isDisabled();

        page.getByLabel("Period").selectOption("custom");

        assertThat(page.getByLabel("From")).isVisible();
        assertThat(page.getByLabel("From")).isEnabled();
    }

    @Test
    void moreFiltersUnfoldsTheSecondaryFilters() {
        openAs("viewer", "/decisions");
        assertThat(page.locator("#f-version")).isHidden();

        button("More filters").click();

        assertThat(page.locator("#f-version")).isVisible();
        assertThat(button("More filters")).hasAttribute("aria-expanded", "true");
    }

    private static String onePage(String packageName) {
        return """
                {"rows":[{"id":9,"timestamp":"%s","packageName":"%s","packageVersion":"1.0.0","ecosystem":"npm",
                  "decisionSource":"API_CACHE","verdict":"ALLOW","reason":null,"executionTimeMs":4,"fullUrl":null,"clientIp":"10.0.0.1",
                  "userAgent":null,"clientId":"ci-runner","validationEvent":null,"validationVerdict":null,"validationService":null,
                  "validationAt":null}],"nextCursor":null}""".formatted(ProxyStubs.NOW, packageName);
    }
}
