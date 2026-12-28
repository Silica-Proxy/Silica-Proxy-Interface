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

import com.microsoft.playwright.Response;
import com.microsoft.playwright.options.LoadState;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class EveryPageUiTest extends BrowserTestSupport {

    /** Script errors are checked by {@link BrowserTestSupport} after each test. */
    @ParameterizedTest
    @ValueSource(strings = {
        "/", "/decisions", "/observation", "/packages", "/packages/view?eco=npm&name=left-pad&version=1.3.0", "/policies",
        "/vulnerabilities", "/vulnerabilities/GHSA-TEST", "/downloads/dangerous", "/external-validation", "/webhooks",
        "/webhooks/deliveries", "/caches", "/jobs", "/configuration", "/system"})
    void thePageLoadsWithoutAnyScriptErrorOrMissingFile(String path) {
        List<String> failures = new CopyOnWriteArrayList<>();
        openAs("operator", "/jobs");
        page.onResponse(response -> {
            if (response.status() >= 400) {
                failures.add(response.status() + " " + response.url());
            }
        });

        Response response = page.navigate(path);
        page.waitForLoadState(LoadState.NETWORKIDLE);

        assertThat(response.status()).isEqualTo(200);
        assertThat(page.locator("main h1")).isVisible();
        assertThat(page.locator("[aria-busy=true]")).hasCount(0);
        assertThat(failures).isEmpty();
    }
}
