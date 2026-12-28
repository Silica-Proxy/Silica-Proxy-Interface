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

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

class LayoutUiTest extends BrowserTestSupport {

    private Locator html() {
        return page.locator("html");
    }

    private Locator menuButton() {
        return page.locator(".menu-toggle");
    }

    @Test
    void theThemeIsKeptAfterAReload() {
        openAs("viewer", "/jobs");
        assertThat(html()).hasAttribute("data-theme", "light");

        button("Toggle theme").click();
        assertThat(html()).hasAttribute("data-theme", "dark");
        page.reload();

        assertThat(html()).hasAttribute("data-theme", "dark");
    }

    @Test
    void theCollapsedMenuIsKeptAfterAReload() {
        openAs("viewer", "/jobs");
        assertThat(page.locator(".sidebar .label").first()).isVisible();

        menuButton().click();
        page.reload();

        assertThat(page.locator(".sidebar .label").first()).isHidden();
        assertThat(menuButton()).hasAttribute("aria-expanded", "false");
    }

    @Test
    void onANarrowScreenTheMenuSlidesOverThePage() {
        page.setViewportSize(400, 800);
        openAs("viewer", "/jobs");
        assertThat(page.locator(".sidebar")).not().isInViewport();
        assertThat(menuButton()).hasAttribute("aria-expanded", "false");

        menuButton().click();
        assertThat(page.locator(".sidebar")).isInViewport();
        page.keyboard().press("Escape");

        assertThat(page.locator(".sidebar")).not().isInViewport();
    }

    @Test
    void slashFocusesTheSearchExceptWhileTyping() {
        openAs("viewer", "/jobs");
        page.keyboard().press("/");
        assertThat(page.locator("#global-search")).isFocused();
        assertThat(page.locator("#global-search")).hasValue("");

        page.keyboard().type("@acme/evil");
        assertThat(page.locator("#global-search")).hasValue("@acme/evil");
    }
}
