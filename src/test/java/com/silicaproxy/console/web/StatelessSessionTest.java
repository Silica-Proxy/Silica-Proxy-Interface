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

package com.silicaproxy.console.web;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.silicaproxy.console.ProxyStubs;
import com.silicaproxy.console.config.CookieFlashMapManager;
import com.silicaproxy.console.config.SignedCookieSecurityContextRepository;
import com.silicaproxy.console.service.StatusService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The console runs behind a load balancer without sticky sessions : a real login, an action and the page after it
 * must work from cookies alone, without ever creating an HTTP session.
 */
@SpringBootTest(properties = "console.session.secret=test-secret-test-secret-test-secret")
class StatelessSessionTest {

    private static final String CSRF_COOKIE = "CONSOLE_CSRF";

    private static final WireMockServer PROXY = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());

    static {
        PROXY.start();
    }

    @DynamicPropertySource
    static void proxyUrl(DynamicPropertyRegistry registry) {
        registry.add("console.proxy.base-url", () -> "http://localhost:" + PROXY.port());
    }

    @AfterAll
    static void stop() {
        PROXY.stop();
    }

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private StatusService statusService;

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        ProxyStubs.install(PROXY);
        statusService.invalidate();
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    private static void assertNoSession(MvcResult result) {
        assertThat(result.getRequest().getSession(false)).as("HTTP session created").isNull();
    }

    /**
     * A real login : the CSRF token comes from the login page and its cookie, as in a browser (the test helper
     * {@code csrf()} would swap in a session-backed token store).
     */
    private Cookie login(String username) throws Exception {
        MvcResult page = mvc.perform(get("/login")).andExpect(status().isOk()).andReturn();
        assertNoSession(page);
        Cookie csrfCookie = page.getResponse().getCookie(CSRF_COOKIE);
        assertThat(csrfCookie).as("CSRF cookie").isNotNull();
        String token = org.jsoup.Jsoup.parse(page.getResponse().getContentAsString(StandardCharsets.UTF_8))
                .selectFirst("form input[name=_csrf]").attr("value");
        MvcResult result = mvc.perform(post("/login").param("username", username).param("password", username)
                        .param("_csrf", token).cookie(csrfCookie))
                .andExpect(redirectedUrl("/")).andReturn();
        assertNoSession(result);
        Cookie cookie = result.getResponse().getCookie(SignedCookieSecurityContextRepository.COOKIE);
        assertThat(cookie).isNotNull();
        return cookie;
    }

    @Test
    void theLoginCookieAloneOpensThePagesWithoutAnySession() throws Exception {
        Cookie auth = login("viewer");

        MvcResult page = mvc.perform(get("/system").cookie(auth)).andExpect(status().isOk()).andReturn();
        assertNoSession(page);
        assertThat(page.getResponse().getContentAsString(StandardCharsets.UTF_8)).contains("viewer");

        mvc.perform(get("/system")).andExpect(redirectedUrl("/login"));
        mvc.perform(get("/system").cookie(new Cookie(auth.getName(), auth.getValue() + "x")))
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void theCsrfTokenAndTheFlashMessageTravelInCookies() throws Exception {
        Cookie auth = login("operator");
        MvcResult jobs = mvc.perform(get("/jobs").cookie(auth)).andExpect(status().isOk()).andReturn();
        Cookie csrfCookie = jobs.getResponse().getCookie(CSRF_COOKIE);
        assertThat(csrfCookie).as("CSRF cookie").isNotNull();
        String token = org.jsoup.Jsoup.parse(jobs.getResponse().getContentAsString(StandardCharsets.UTF_8))
                .selectFirst("meta[name=_csrf]").attr("content");

        MvcResult action = mvc.perform(post("/jobs/vulnerability-sync").cookie(auth, csrfCookie).param("_csrf", token))
                .andExpect(redirectedUrl("/jobs")).andReturn();
        assertNoSession(action);
        Cookie flash = action.getResponse().getCookie(CookieFlashMapManager.COOKIE);
        assertThat(flash).as("flash cookie").isNotNull();

        MvcResult next = mvc.perform(get("/jobs").cookie(auth, csrfCookie, flash)).andExpect(status().isOk()).andReturn();
        assertThat(next.getResponse().getContentAsString(StandardCharsets.UTF_8))
                .contains("Vulnerability synchronization started");
        assertThat(next.getResponse().getCookie(CookieFlashMapManager.COOKIE).getMaxAge()).as("flash consumed").isZero();
    }

    @Test
    void anActionWithoutTheCsrfCookieIsRefused() throws Exception {
        Cookie auth = login("operator");
        mvc.perform(post("/jobs/vulnerability-sync").cookie(auth).param("_csrf", "forged"))
                .andExpect(status().isForbidden());
    }

    @Test
    void theEcosystemFilterIsRememberedInACookie() throws Exception {
        Cookie auth = login("viewer");
        MvcResult result = mvc.perform(get("/prefs/ecosystem").param("eco", "npm").param("back", "/search?q=left-pad").cookie(auth))
                .andReturn();
        assertNoSession(result);
        Cookie eco = result.getResponse().getCookie(Ecosystems.COOKIE);
        assertThat(eco.getValue()).isEqualTo("npm");

        mvc.perform(get("/search").param("q", "left-pad").cookie(auth, eco))
                .andExpect(redirectedUrl("/packages/view?eco=npm&name=left-pad"));
    }
}
