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
import org.junit.jupiter.api.Test;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class ActionsUiTest extends BrowserTestSupport {

    private static final String SYNC = "/api/vulnerabilities/sync/force";

    private Locator dialog() {
        return page.locator("#confirm-dialog");
    }

    @Test
    void aCancelledConfirmationSendsNothing() {
        openAs("operator", "/jobs");
        button("▶ Vulnerabilities").click();
        assertThat(dialog()).containsText("Start a full vulnerability sync?");

        dialog().getByText("Cancel").click();

        assertThat(dialog()).isHidden();
        // A page loaded afterwards : a submission wrongly sent would have reached the proxy by then.
        page.navigate("/jobs");
        PROXY.verify(0, postRequestedFor(urlEqualTo(SYNC)));
    }

    @Test
    void aConfirmedActionIsSentOnceAndItsOutcomeIsShown() {
        openAs("operator", "/jobs");
        button("▶ Vulnerabilities").click();
        assertThat(dialog()).isVisible();
        PROXY.verify(0, postRequestedFor(urlEqualTo(SYNC)));

        dialog().locator("button[value=ok]").click();

        assertThat(page.locator(".flash.success")).isVisible();
        PROXY.verify(1, postRequestedFor(urlEqualTo(SYNC)).withHeader("Authorization", equalTo("Bearer test-action-key")));

        page.locator(".flash.success .flash-close").click();
        assertThat(page.locator(".flash.success")).hasCount(0);
    }

    @Test
    void theConfirmationNamesTheTargetedPackage() {
        openAs("operator", "/external-validation");
        page.locator("tr form[data-confirm] button").first().click();

        assertThat(dialog().locator(".confirm-target")).hasText("npm · evil@6.6.6");
    }
}
