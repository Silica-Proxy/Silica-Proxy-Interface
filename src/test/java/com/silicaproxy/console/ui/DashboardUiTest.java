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

import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class DashboardUiTest extends BrowserTestSupport {

    @Test
    void theBodyIsLoadedAndTheChartIsDrawn() {
        openAs("viewer", "/");

        assertThat(page.locator("canvas[data-chart]")).isVisible();
        page.waitForFunction("""
                () => {
                  const canvas = document.querySelector('canvas[data-chart]');
                  return window.Chart && Chart.getChart(canvas)
                    && canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data.some(v => v !== 0);
                }""");
    }

    @Test
    void theAlertCountIsInTheTabTitle() {
        openAs("viewer", "/");

        String alerts = page.locator("body").getAttribute("data-alerts");
        assertThat(page.locator(".alert-pill")).containsText(alerts);
        assertThat(page).hasTitle(Pattern.compile("^\\(" + alerts + "\\) "));
    }
}
