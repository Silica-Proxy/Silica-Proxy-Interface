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
import com.silicaproxy.console.service.StatusService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;

/**
 * Renders every page against a WireMock that plays the proxy API : the console has no other dependency.
 */
@SpringBootTest
class ConsolePagesTest {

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

    @Test
    void anonymousUsersAreSentToTheLoginPage() throws Exception {
        mvc.perform(get("/")).andExpect(status().is3xxRedirection()).andExpect(redirectedUrl("/login"));
        mvc.perform(get("/login")).andExpect(status().isOk()).andExpect(content().string(containsString("Log in")));
    }

    @Test
    void dashboardShowsKpisAlertsAndStatusBar() throws Exception {
        // The page shows its header and the status bar right away, then loads its figures.
        mvc.perform(get("/").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(
                        containsString("<html lang=\"en\">"),
                        containsString("Dashboard"),
                        containsString("DEGRADED"),
                        containsString("287 d"),
                        containsString("hx-get=\"/dashboard/body?range=24h\""))));
        mvc.perform(get("/dashboard/body").header("HX-Request", "true").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(
                        containsString("left-pad"),
                        containsString("ci-runner"),
                        containsString("Quarantine"),
                        containsString("upstream host(s) suspended"),
                        containsString("Sync “osv-npm” failed"),
                        containsString("data-chart"))));
    }

    @Test
    void theBrowserLanguagePicksFrench() throws Exception {
        mvc.perform(get("/").header("Accept-Language", "fr-FR,fr;q=0.9,en;q=0.8").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(
                        containsString("<html lang=\"fr\">"),
                        containsString("Tableau de bord"),
                        containsString("287 j"))));
        mvc.perform(get("/dashboard/body").header("Accept-Language", "fr-FR,fr;q=0.9,en;q=0.8").header("HX-Request", "true")
                        .with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(
                        containsString("Quarantaine"),
                        containsString("hôte(s) amont suspendu(s)"),
                        containsString("Synchro « osv-npm » en échec"),
                        containsString("429 (réessayer)"))));
        mvc.perform(get("/login").header("Accept-Language", "fr"))
                .andExpect(content().string(containsString("Se connecter")));
        mvc.perform(get("/configuration").header("Accept-Language", "fr").with(user("viewer").roles("VIEWER")))
                .andExpect(content().string(allOf(containsString("14 jour(s) minimum"), containsString("max autorisé MEDIUM / CVSS 6.9"))));
    }

    @Test
    void anUnsupportedBrowserLanguageFallsBackToEnglish() throws Exception {
        mvc.perform(get("/").header("Accept-Language", "de-DE,de;q=0.9").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("<html lang=\"en\">"), containsString("Dashboard"))));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/decisions", "/decisions?verdict=BLOCK&pkg=%3Dlodash&range=7d", "/decisions?range=30j", "/packages",
        "/packages/view?eco=npm&name=left-pad&version=1.3.0", "/packages/view?eco=npm&name=@scope/pkg",
        "/policies", "/policies?evalEco=npm&evalPkg=left-pad&evalVersion=1.0.0&simPkg=left-pad&simVersion=1.3.0",
        "/vulnerabilities", "/vulnerabilities?q=GHSA-TEST", "/vulnerabilities/GHSA-TEST",
        "/external-validation", "/caches", "/caches?q=lodash", "/jobs", "/jobs?job=osv-npm", "/configuration", "/system"})
    void everyPageRendersForAViewer(String path) throws Exception {
        for (String language : new String[]{"en", "fr"}) {
            mvc.perform(get(path).header("Accept-Language", language).with(user("viewer").roles("VIEWER")))
                    .andExpect(status().isOk())
                    .andExpect(content().string(allOf(containsString("SilicaProxy"), not(containsString("TemplateProcessingException")),
                            not(containsString("flash error")), not(containsString("??")))));
        }
    }

    @Test
    void decisionsExplorerUsesTheAdminApiWithTheAuditKey() throws Exception {
        mvc.perform(get("/decisions?verdict=RETRY&pkg=left").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("pending-pkg"), containsString("Load more"))));
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/audit/decisions"))
                .withQueryParam("verdict", equalTo("RETRY"))
                .withQueryParam("package", equalTo("left"))
                .withHeader("Authorization", equalTo("Bearer test-audit-key")));
    }

    @Test
    void decisionFragmentsForHtmx() throws Exception {
        mvc.perform(get("/decisions?before=1700000000000000_1").header("HX-Request", "true").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("left-pad"), not(containsString("<aside class=\"sidebar\"")))));
        mvc.perform(get("/decisions/live?after=1700000000000000_1").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("live-poller"), containsString("hx-swap-oob"))));
        mvc.perform(get("/decisions/3?ts=" + ProxyStubs.NOW).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("Package page"), containsString("too recent"))));
        mvc.perform(get("/decisions/1?ts=" + ProxyStubs.NOW).header("Accept-Language", "fr").with(user("viewer").roles("VIEWER")))
                .andExpect(content().string(allOf(containsString("Fiche paquet"), not(containsString("??")))));
    }

    @Test
    void decisionsShowWhenTheExternalValidationCameBackAndItsResult() throws Exception {
        mvc.perform(get("/decisions").with(user("viewer").roles("VIEWER")))
                .andExpect(content().string(allOf(containsString("→ callback"), containsString(">ALLOWED</span>"),
                        containsString("packagebehaviorguardian"))));
        mvc.perform(get("/decisions/1?ts=" + ProxyStubs.NOW).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(
                        containsString("Callback from packagebehaviorguardian: ALLOWED"),
                        containsString("External validation history"),
                        containsString("Request refused by the service"),
                        containsString("Service callback"),
                        containsString("HTTP 400 · 22 ms"),
                        containsString("artifact host not allowed"))));
        mvc.perform(get("/external-validation").with(user("viewer").roles("VIEWER")))
                .andExpect(content().string(allOf(containsString("Rejected callbacks"), containsString("Unknown callback token"),
                        containsString("172.31.0.9"))));
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/external-validation/events"))
                .withQueryParam("packageName", equalTo("pending-pkg")).withQueryParam("version", equalTo("1.0.0")));
    }

    @Test
    void csvExportPagesThroughTheApiAndNeutralisesFormulas() throws Exception {
        PROXY.stubFor(com.github.tomakehurst.wiremock.client.WireMock.get(urlPathEqualTo("/api/admin/audit/decisions"))
                .willReturn(com.github.tomakehurst.wiremock.client.WireMock.okJson("""
                        {"rows":[{"id":1,"timestamp":"%s","packageName":"=cmd","packageVersion":"1","ecosystem":"npm",
                          "decisionSource":"API_CACHE","verdict":"ALLOW","reason":"a,b","executionTimeMs":1,"fullUrl":"u"}],
                         "nextCursor":null}""".formatted(ProxyStubs.NOW))));
        mvc.perform(get("/decisions/export.csv").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", containsString("silicaproxy-decisions.csv")))
                .andExpect(content().string(allOf(containsString("'=cmd"), containsString("\"a,b\""))));
    }

    @Test
    void viewersCannotTriggerActions() throws Exception {
        mvc.perform(post("/jobs/gitops-sync").with(csrf()).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/external-validation/evict").param("eco", "npm").param("name", "x").param("version", "1")
                        .with(csrf()).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isForbidden());
        PROXY.verify(0, postRequestedFor(urlPathEqualTo("/api/gitops/sync/force")));
        PROXY.verify(0, deleteRequestedFor(urlPathEqualTo("/api/external-validation/cache")));
    }

    @Test
    void actionsWithoutCsrfTokenAreRefusedEvenForAnOperator() throws Exception {
        mvc.perform(post("/jobs/vulnerability-sync").with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/external-validation/evict").param("eco", "npm").param("name", "x").param("version", "1")
                        .with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/jobs/vulnerability-sync").with(csrf()))
                .andExpect(status().is3xxRedirection()).andExpect(redirectedUrl("/login"));
        PROXY.verify(0, postRequestedFor(urlPathEqualTo("/api/vulnerabilities/sync/force")));
        PROXY.verify(0, deleteRequestedFor(urlPathEqualTo("/api/external-validation/cache")));
    }

    @Test
    void operatorActionsUseTheActionKeyAndReportTheOutcome() throws Exception {
        mvc.perform(post("/jobs/vulnerability-sync").with(csrf()).with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(redirectedUrl("/jobs"))
                .andExpect(flash().attribute("flashSuccess", "Vulnerability synchronization started"));
        PROXY.verify(postRequestedFor(urlPathEqualTo("/api/vulnerabilities/sync/force"))
                .withHeader("Authorization", equalTo("Bearer test-action-key")));

        mvc.perform(post("/jobs/gitops-sync").with(csrf()).with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(flash().attribute("flashError", containsString("already running")));

        mvc.perform(post("/packages/revalidate").param("eco", "npm").param("name", "@scope/pkg").param("version", "1.0.0+build")
                        .with(csrf()).with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(status().is3xxRedirection())
                .andExpect(flash().attribute("flashSuccess", containsString("Revalidation forced")));
        PROXY.verify(deleteRequestedFor(urlPathEqualTo("/api/external-validation/cache"))
                .withQueryParam("packageName", equalTo("@scope/pkg"))
                .withQueryParam("version", equalTo("1.0.0+build")));

        mvc.perform(get("/system").with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(content().string(allOf(containsString("Vulnerability sync"), containsString("failed"))));
    }

    @Test
    void actionsRedirectOnlyToLocalPaths() throws Exception {
        mvc.perform(post("/external-validation/evict").param("eco", "npm").param("name", "x").param("version", "1")
                        .param("back", "//evil.example.com").with(csrf()).with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(redirectedUrl("/external-validation"));
    }

    @Test
    void policySimulationReplaysOnRecentDecisions() throws Exception {
        mvc.perform(post("/policies/simulate").with(csrf()).with(user("viewer").roles("VIEWER"))
                        .param("simEco", "npm").param("simPkg", "left-pad").param("simVersion", "1.3.0").param("replay", "true")
                        .param("replayRange", "7d")
                        .param("yaml", "rules:\n  - package: \"left-*\"\n    version: \"*\"\n    action: block\n    reason: x\n"))
                .andExpect(status().isOk())
                .andExpect(content().string(allOf(containsString("Would become blocked"), containsString("left-pad@1.3.0: blocked"),
                        containsString("ci-runner"))));
        PROXY.verify(getRequestedFor(urlPathEqualTo("/api/admin/audit/distinct")).withQueryParam("pattern", equalTo("left-*")));

        mvc.perform(post("/policies/simulate").with(csrf()).with(user("viewer").roles("VIEWER"))
                        .param("simEco", "npm").param("yaml", "rules:\n  - package: x\n    action: maybe\n"))
                .andExpect(content().string(containsString("must be allow or block")));
    }

    @Test
    void configurationShowsTheEffectivePolicyWithSecretsMasked() throws Exception {
        mvc.perform(get("/configuration").with(user("viewer").roles("VIEWER")))
                .andExpect(content().string(allOf(containsString("14 day(s) minimum"), containsString("max allowed MEDIUM / CVSS 6.9"),
                        containsString("scanner"), not(containsString("****")))));
    }

    @Test
    void caCertificateIsServedByTheConsole() throws Exception {
        mvc.perform(get("/system/ca.pem").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("BEGIN CERTIFICATE")));
    }

    @Test
    void anUnreachableProxyGivesAReadablePage() throws Exception {
        PROXY.resetAll();
        statusService.invalidate();
        mvc.perform(get("/jobs").with(user("viewer").roles("VIEWER")))
                .andExpect(status().isBadGateway())
                .andExpect(content().string(containsString("Proxy unreachable")));
    }
}
