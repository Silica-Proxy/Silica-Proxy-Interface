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

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.Tracing;
import com.microsoft.playwright.options.AriaRole;
import com.silicaproxy.console.ProxyStubs;
import com.silicaproxy.console.service.StatusService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.extension.AfterTestExecutionCallback;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests in a real browser, for what only runs there : console.js, htmx and the charts. A WireMock plays the proxy.
 * The application and the browser are shared by every subclass ; each test has its own browser context (cookies, storage).
 */
@Tag("ui")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
abstract class BrowserTestSupport {

    static final WireMockServer PROXY = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());

    private static final Path TRACES = Path.of(System.getProperty("ui.traces", "build/reports/ui-traces"));

    private static final Playwright PLAYWRIGHT;
    private static final Browser BROWSER;

    static {
        PROXY.start();
        PLAYWRIGHT = Playwright.create();
        BROWSER = PLAYWRIGHT.chromium().launch();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            PLAYWRIGHT.close();
            PROXY.stop();
        }));
    }

    @DynamicPropertySource
    static void proxyUrl(DynamicPropertyRegistry registry) {
        registry.add("console.proxy.base-url", () -> "http://localhost:" + PROXY.port());
    }

    @LocalServerPort
    private int port;

    @Autowired
    private StatusService statusService;

    private final List<String> scriptErrors = new CopyOnWriteArrayList<>();
    private boolean failed;

    @RegisterExtension
    final AfterTestExecutionCallback outcome = test -> failed = test.getExecutionException().isPresent();

    BrowserContext context;
    Page page;

    @BeforeEach
    void openBrowser() {
        PROXY.resetAll();
        ProxyStubs.install(PROXY);
        statusService.invalidate();
        context = BROWSER.newContext(new Browser.NewContextOptions()
                .setBaseURL("http://localhost:" + port).setLocale("en-US").setViewportSize(1440, 900));
        context.tracing().start(new Tracing.StartOptions().setScreenshots(true).setSnapshots(true));
        page = context.newPage();
        page.onPageError(scriptErrors::add);
    }

    /** Fails on any uncaught script error, and keeps the trace of a failed test. */
    @AfterEach
    void closeBrowser(TestInfo test) {
        try {
            if (failed || !scriptErrors.isEmpty()) {
                context.tracing().stop(new Tracing.StopOptions().setPath(TRACES.resolve(
                        (getClass().getSimpleName() + "." + test.getTestMethod().orElseThrow().getName() + "." + test.getDisplayName())
                                .replaceAll("[^A-Za-z0-9.]+", "-") + ".zip")));
            }
        } finally {
            context.close();
        }
        assertThat(scriptErrors).as("uncaught script errors").isEmpty();
    }

    /** Opens {@code path}, going through the login form as {@code user} (whose password is the same). */
    void openAs(String user, String path) {
        page.navigate(path);
        login(user, user);
        page.waitForURL(url -> !url.contains("/login"));
    }

    void login(String user, String password) {
        page.getByLabel("Username").fill(user);
        page.getByLabel("Password").fill(password);
        button("Log in").click();
    }

    Locator button(String name) {
        return page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName(name).setExact(true));
    }
}
