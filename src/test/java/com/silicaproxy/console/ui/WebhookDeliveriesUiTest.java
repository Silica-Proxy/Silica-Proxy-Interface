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
import com.silicaproxy.console.ProxyStubs;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static com.github.tomakehurst.wiremock.client.WireMock.absent;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class WebhookDeliveriesUiTest extends BrowserTestSupport {

    private static final String RETRY = "/api/webhooks/deliveries/retry";

    private Locator rows() {
        return page.locator("tbody tr.clickable");
    }

    private Locator drawer() {
        return page.locator("#drawer .drawer");
    }

    private void openTheFailedEvent() {
        rows().filter(new Locator.FilterOptions().setHasText("Given up")).click();
        assertThat(drawer()).isFocused();
    }

    private void confirm() {
        page.locator("#confirm-dialog button[value=ok]").click();
    }

    @Test
    void theDetailsShowTheBodySentAndCloseWithTheCrossOrTheBackdrop() {
        openAs("viewer", "/webhooks/deliveries");
        openTheFailedEvent();
        assertThat(drawer().locator("#delivery-payload")).containsText("evil");
        // Only a decision has a shareable link.
        assertThat(page).hasURL(Pattern.compile("/webhooks/deliveries(\\?continue)?$"));

        drawer().locator(".close").click();
        assertThat(drawer()).hasCount(0);

        openTheFailedEvent();
        page.locator(".drawer-backdrop").click(new Locator.ClickOptions().setPosition(10, 400));
        assertThat(drawer()).hasCount(0);
    }

    @Test
    void loadMoreAppendsTheNextPage() {
        PROXY.stubFor(get(urlPathEqualTo("/api/admin/webhooks/deliveries")).withQueryParam("before", matching(".+")).willReturn(okJson("""
                {"rows":[{"id":5,"eventId":"e5","endpoint":"older-api","eventType":"DANGER_BLOCKED","status":"SENT","attempts":1,
                  "nextAttemptAt":null,"lastError":null,"createdAt":"%s","updatedAt":"%s"}],"nextCursor":null}"""
                .formatted(ProxyStubs.NOW, ProxyStubs.NOW))));
        openAs("viewer", "/webhooks/deliveries");
        assertThat(rows()).hasCount(3);

        button("Load more").click();

        assertThat(rows()).hasCount(4);
        assertThat(rows().last()).containsText("older-api");
        assertThat(button("Load more")).hasCount(0);
    }

    @Test
    void oneEventIsSentAgainFromItsDetailsAndTheFiltersAreKept() {
        openAs("operator", "/webhooks/deliveries?status=FAILED");
        openTheFailedEvent();
        drawer().getByText("Send again").click();
        assertThat(page.locator("#confirm-dialog")).containsText("Send this event again to “purge”?");
        PROXY.verify(0, postRequestedFor(urlPathEqualTo(RETRY)));

        confirm();

        assertThat(page.locator(".flash.success")).containsText("put back in the queue");
        assertThat(page.locator("#w-status")).hasValue("FAILED");
        PROXY.verify(1, postRequestedFor(urlPathEqualTo(RETRY))
                .withQueryParam("endpoint", equalTo("purge")).withQueryParam("id", equalTo("12")));
    }

    @Test
    void everyEventOfAnApiIsSentAgain() {
        openAs("operator", "/webhooks/deliveries");
        button("Send all again: purge").click();

        confirm();

        assertThat(page.locator(".flash.success")).containsText("put back in the queue");
        PROXY.verify(1, postRequestedFor(urlPathEqualTo(RETRY))
                .withQueryParam("endpoint", equalTo("purge")).withQueryParam("id", absent()));
    }
}
