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

import java.util.List;
import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class SystemUiTest extends BrowserTestSupport {

    @Test
    void eachCertificateTabShowsItsOwnHelp() {
        openAs("viewer", "/system");
        assertThat(page.locator("#ca-npm")).isVisible();

        page.locator(".tabs a").filter(new Locator.FilterOptions().setHasText("Maven / Java")).click();

        assertThat(page.locator("#ca-maven")).isVisible();
        assertThat(page.locator("#ca-npm")).isHidden();
        assertThat(page.locator(".tabs a.active")).hasText("Maven / Java");
    }

    @Test
    void theCopyButtonCopiesTheCommandNextToIt() {
        context.grantPermissions(List.of("clipboard-read", "clipboard-write"));
        openAs("viewer", "/system");
        Locator copy = page.locator("[data-copy-from='#ca-npm-test']");

        copy.click();

        assertThat(copy).hasClass(Pattern.compile("\\bcopied\\b"));
        assertThat(page.evaluate("() => navigator.clipboard.readText()")).isEqualTo("npm view lodash version");
    }
}
