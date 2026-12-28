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

import org.junit.jupiter.api.Test;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class PoliciesUiTest extends BrowserTestSupport {

    /** The form has no CSRF field : this only passes when console.js adds the token to the htmx request. */
    @Test
    void theSimulationIsShownWithoutLeavingThePage() {
        openAs("viewer", "/policies");
        page.locator("#s-pkg").fill("left-pad");
        page.locator("#s-ver").fill("1.3.0");

        button("Simulate").click();

        assertThat(page.locator("#simulation-result .verdict-banner.block")).containsText("left-pad");
        assertThat(page.locator("#simulation-result")).containsText("Would become blocked");
        assertThat(page.locator("#s-pkg")).hasValue("left-pad");
        PROXY.verify(postRequestedFor(urlEqualTo("/api/policies/simulate")));
    }
}
