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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class ObservationUiTest extends BrowserTestSupport {

    @BeforeEach
    void observe() {
        ProxyStubs.installObservation(PROXY);
    }

    @Test
    void theFiguresReplaceTheSkeleton() {
        openAs("viewer", "/observation");

        assertThat(page.locator(".observing")).isVisible();
        assertThat(page.locator("#observation-body .incident")).containsText("evil");
        assertThat(page.locator(".skeleton")).hasCount(0);
    }

    @Test
    void theChosenPeriodReloadsTheFigures() {
        openAs("viewer", "/observation");
        Locator shortest = page.locator(".segmented[aria-label=Period] a").first();
        assertThat(shortest).not().hasClass("active");

        shortest.click();

        assertThat(page).hasURL(Pattern.compile("/observation\\?range="));
        assertThat(shortest).hasClass("active");
        assertThat(page.locator("#observation-body .incident")).isVisible();
    }

    @Test
    void aFigureOpensTheDecisionsBehindIt() {
        openAs("viewer", "/observation");
        page.locator("#observation-body a.kpi.would").click();

        assertThat(page).hasURL(Pattern.compile("/decisions\\?.*verdict=WOULD_BLOCK"));
        assertThat(page.locator("#rows-body tr.clickable")).hasCount(3);
    }
}
