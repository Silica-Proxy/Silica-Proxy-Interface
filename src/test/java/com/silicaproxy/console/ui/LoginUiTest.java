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

class LoginUiTest extends BrowserTestSupport {

    @Test
    void theLoginGoesBackToTheRequestedPage() {
        page.navigate("/policies");
        assertThat(page).hasURL(Pattern.compile("/login"));

        login("viewer", "viewer");

        assertThat(page).hasURL(Pattern.compile("/policies(\\?.*)?$"));
        assertThat(page.locator(".user .role")).hasText("Viewer");
    }

    @Test
    void aWrongPasswordIsSaid() {
        page.navigate("/login");
        login("viewer", "wrong");

        assertThat(page.locator(".flash.error")).hasText("Wrong username or password.");
    }

    @Test
    void afterTheLogoutThePagesAskForTheLoginAgain() {
        openAs("viewer", "/jobs");
        button("Log out").click();
        assertThat(page.locator(".flash.success")).hasText("You are logged out.");

        page.navigate("/jobs");
        assertThat(page).hasURL(Pattern.compile("/login"));
    }
}
