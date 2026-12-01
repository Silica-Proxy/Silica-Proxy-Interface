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

import com.github.tomakehurst.wiremock.client.WireMock;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The "decision inputs" card of the package page : one line per pipeline step, its status icon, and which step
 * produced the last decision.
 */
class PackagePageTest extends ProxyPageTestSupport {

    private static final String NOW = Instant.now().toString();
    private static final String IN_AN_HOUR = Instant.now().plus(1, ChronoUnit.HOURS).toString();
    private static final String HOUR_AGO = Instant.now().minus(1, ChronoUnit.HOURS).toString();
    private static final String MONTH_AGO = Instant.now().minus(30, ChronoUnit.DAYS).toString();

    /** One line of the steps list as the viewer sees it. */
    record StepLine(String name, String icon, String summary, boolean decisive, boolean decisiveBadge) {
    }

    private static final int POLICY = 0;
    private static final int VULNS = 1;
    private static final int CACHE = 2;
    private static final int REGISTRY = 3;
    private static final int DEPRECATION = 4;
    private static final int QUARANTINE = 5;
    private static final int EXTERNAL = 6;
    private static final int LIVE = 7;

    @BeforeEach
    void cleanBaseline() {
        // A clean baseline : no rule, no vulnerability, not deprecated, old enough, no external result.
        policy("NO_MATCH", "[]");
        vulnerabilities("[]");
        metadata(MONTH_AGO, "[]");
        validations("[]");
        verdicts("[]");
    }

    // ── Decisive step ───────────────────────────────────────────────────────────────────────

    @Test
    void theStepsFollowThePipelineOrder() throws Exception {
        seen("DEFAULT", "ALLOW", null);

        assertThat(steps(page("1.3.0"))).extracting(StepLine::name).containsExactly("Company policy", "Local vulnerabilities",
                "API cache", "Upstream registry", "Deprecation", "Quarantine", "External validation", "Live APIs (OSV / deps.dev)");
    }

    @Test
    void aCompanyPolicyDecisionMarksThePolicyStepAndGreysTheLaterPasses() throws Exception {
        seen("COMPANY_POLICY", "ALLOW", "allowed by company policy");
        policy("ALLOWED", """
                [{"packageName":"left-pad","versionPattern":"*","policyAction":"ALLOW","reason":"vetted","specificity":3,"wins":true}]""");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps.get(POLICY)).satisfies(s -> {
            assertThat(s.decisive()).isTrue();
            assertThat(s.decisiveBadge()).isTrue();
            assertThat(s.icon()).isEqualTo("✓");
            assertThat(s.summary()).contains("Allow rule: left-pad @ * — vetted");
        });
        // Later steps that would have passed are shown as "not reached" ; the others keep their dot.
        assertThat(steps).extracting(StepLine::icon).containsExactly("✓", "○", "●", "●", "○", "○", "●", "●");
        assertThat(steps.get(LIVE).summary()).contains("Not queried on the last decision: an earlier step ruled");
        assertThat(steps).filteredOn(StepLine::decisive).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"OSV_LIVE", "DEPS_DEV"})
    void aLiveApiDecisionMarksTheLiveStepAsDecisiveWithItsReason(String source) throws Exception {
        seen(source, "BLOCK", "CVE-2099-42 reported by " + source);
        validations(validation("ALLOWED"));

        List<StepLine> steps = steps(page("1.3.0"));

        StepLine live = steps.get(LIVE);
        assertThat(live.name()).isEqualTo("Live APIs (OSV / deps.dev)");
        assertThat(live.decisive()).isTrue();
        assertThat(live.decisiveBadge()).isTrue();
        assertThat(live.icon()).isEqualTo("✗");
        assertThat(live.summary()).contains("CVE-2099-42 reported by " + source).contains("(verdict then kept in the API cache");
        // Earlier passes keep their green check.
        assertThat(steps).extracting(StepLine::icon).containsExactly("●", "✓", "●", "●", "✓", "✓", "✓", "✗");
        assertThat(steps).filteredOn(StepLine::decisive).hasSize(1);
    }

    @Test
    void anAllowedLiveDecisionWithoutReasonNamesTheService() throws Exception {
        seen("DEPS_DEV", "ALLOW", null);

        StepLine live = steps(page("1.3.0")).get(LIVE);

        assertThat(live.icon()).isEqualTo("✓");
        assertThat(live.summary()).contains("Verdict from deps.dev");
    }

    @ParameterizedTest
    @ValueSource(strings = {"UNIDENTIFIED_ARTIFACT", "UNKNOWN_SOURCE"})
    void aSourceWithoutMatchingStepMarksNothingDecisive(String source) throws Exception {
        seen(source, "ALLOW", null);

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps).hasSize(8).noneMatch(StepLine::decisive).noneMatch(StepLine::decisiveBadge);
        assertThat(steps).extracting(StepLine::icon).containsExactly("●", "✓", "●", "●", "✓", "✓", "●", "●");
        assertThat(steps.get(LIVE).summary()).contains("Queried in real time when no earlier step rules");
    }

    // ── Decisions taken outside the stored inputs : registry, live APIs, default ──────────────

    @Test
    void aVersionUnknownToTheRegistryMarksTheRegistryStep() throws Exception {
        seen("REGISTRY_NOT_FOUND", "BLOCK", "Package version is unknown to the registry");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps.get(REGISTRY)).satisfies(s -> {
            assertThat(s.decisive()).isTrue();
            assertThat(s.icon()).isEqualTo("✗");
            assertThat(s.summary()).contains("Package version is unknown to the registry").contains("unknown-version-action is BLOCK");
        });
        assertThat(steps).filteredOn(StepLine::decisive).hasSize(1);
        assertThat(steps.get(LIVE).summary()).contains("Not queried on the last decision");
    }

    @Test
    void aRegistryRateLimitingTheProxyIsARetryOnTheRegistryStep() throws Exception {
        seen("UPSTREAM_THROTTLED", "BLOCK", "The public registry is rate-limiting the proxy, the publication date cannot be verified yet.");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps.get(REGISTRY).decisive()).isTrue();
        assertThat(steps.get(REGISTRY).icon()).isEqualTo("⏳");
        assertThat(steps.get(LIVE).decisive()).isFalse();
    }

    @Test
    void liveApisRateLimitingTheProxyIsARetryOnTheLiveStep() throws Exception {
        seen("UPSTREAM_THROTTLED", "BLOCK", "External vulnerability APIs are rate-limiting the proxy, the package cannot be checked yet.");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps.get(LIVE).decisive()).isTrue();
        assertThat(steps.get(LIVE).icon()).isEqualTo("⏳");
        assertThat(steps.get(REGISTRY).decisive()).isFalse();
    }

    @Test
    void aRegistryFailClosedBlocksOnTheRegistryStep() throws Exception {
        seen("REGISTRY_ERROR", "BLOCK", null);

        StepLine registry = steps(page("1.3.0")).get(REGISTRY);

        assertThat(registry.decisive()).isTrue();
        assertThat(registry.icon()).isEqualTo("✗");
        assertThat(registry.summary()).contains("Registry unreachable and the proxy is in fail-closed");
    }

    @Test
    void aRegistryFailOpenSkipsDeprecationAndQuarantineButNotTheLaterSteps() throws Exception {
        seen("REGISTRY_ERROR", "ALLOW", "Fail open due to public registry unavailability.");
        config("""
                {"quarantine.enabled":"true","quarantine.default-min-age-days":"7"}""");
        // Local data that would read as "blocking" : not evaluated by the proxy on a registry error.
        metadata(NOW, "[{\"version\":\"1.3.0\",\"reason\":\"old\"}]");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps).extracting(StepLine::icon).containsExactly("●", "✓", "●", "✓", "●", "●", "●", "✓");
        assertThat(steps.get(REGISTRY).decisive()).isTrue();
        assertThat(steps.get(REGISTRY).summary()).contains("Fail open due to public registry unavailability")
                .contains("deprecation and quarantine skipped");
        assertThat(steps.get(DEPRECATION).summary()).contains("Skipped: the registry did not answer");
        assertThat(steps.get(QUARANTINE).summary()).contains("Skipped: the registry did not answer");
        assertThat(steps.get(LIVE).summary()).contains("Queried despite the registry error: no block");
    }

    @Test
    void aRegistryFailOpenWithoutVulnerabilityCheckSaysTheLiveApisWereNotQueried() throws Exception {
        seen("REGISTRY_ERROR", "ALLOW", null);
        config("""
                {"quarantine.enabled":"true","quarantine.check-vulnerabilities-on-registry-error":"false"}""");

        StepLine live = steps(page("1.3.0")).get(LIVE);

        assertThat(live.icon()).isEqualTo("●");
        assertThat(live.summary()).contains("Not queried: quarantine.check-vulnerabilities-on-registry-error is disabled");
    }

    @ParameterizedTest
    @ValueSource(strings = {"BLOCK", "ALLOW"})
    void aFailureOfEveryLiveApiIsShownOnTheLiveStep(String verdict) throws Exception {
        seen("API_FALLBACK_ERROR", verdict, null);

        List<StepLine> steps = steps(page("1.3.0"));

        StepLine live = steps.get(LIVE);
        assertThat(live.decisive()).isTrue();
        assertThat(live.icon()).isEqualTo("BLOCK".equals(verdict) ? "✗" : "✓");
        assertThat(live.summary()).contains("Every enabled live API failed")
                .contains("BLOCK".equals(verdict) ? "at least one of them is in fail-closed" : "allowed by fail-open");
        assertThat(steps).filteredOn(StepLine::decisive).hasSize(1);
    }

    @Test
    void aDefaultDecisionIsShownOnTheLiveStep() throws Exception {
        seen("DEFAULT", "ALLOW", "Allowed by default (no blocking rule).");

        StepLine live = steps(page("1.3.0")).get(LIVE);

        assertThat(live.decisive()).isTrue();
        assertThat(live.icon()).isEqualTo("✓");
        assertThat(live.summary()).contains("No live API enabled: allowed by default");
    }

    @Test
    void aVersionNotRequestedRecentlyShowsTheBannerAndNoDecisiveStep() throws Exception {
        seen("REGISTRY_QUARANTINE", "BLOCK", "too young");

        Document page = page("2.0.0");

        assertThat(page.select(".verdict-banner.muted").text()).isEqualTo("Version not requested recently: known inputs below");
        assertThat(steps(page)).hasSize(8).noneMatch(StepLine::decisive);
    }

    // ── Failing steps ───────────────────────────────────────────────────────────────────────

    @Test
    void blockingStepsShowACrossAndMissingInformationADot() throws Exception {
        seen("REGISTRY_QUARANTINE", "BLOCK", "too young");
        policy("BLOCKED", """
                [{"packageName":"left-pad","versionPattern":"1.3.0","policyAction":"BLOCK","reason":"banned","specificity":3,"wins":true}]""");
        search("""
                [{"id":"GHSA-AAAA","source":"GHSA","packageName":"left-pad","ecosystem":"npm","summary":"bad","cvssScore":9.8,
                  "publishedAt":null,"matchedVersions":["1.3.0"],"affectedRanges":[]}]""", cacheEntry(false, "OSV_LIVE", false));
        metadata(NOW, """
                [{"version":"1.3.0","reason":"use pad-left"}]""");
        verdicts("""
                [{"service":"scanner","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","reason":"install script","createdAt":"%s"}]
                """.formatted(NOW));

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps).extracting(StepLine::icon).containsExactly("✗", "✗", "✗", "●", "✗", "✗", "✗", "●");
        assertThat(steps).extracting(StepLine::summary).satisfiesExactly(
                s -> assertThat(s).contains("Block rule: left-pad @ 1.3.0 — banned"),
                s -> assertThat(s).contains("1 vulnerability(ies), max CVSS 9.8: GHSA-AAAA"),
                s -> assertThat(s).contains("Cached block verdict, still valid (origin: OSV (live))"),
                s -> assertThat(s).contains("Queried for the publication date"),
                s -> assertThat(s).contains("Deprecated version: use pad-left"),
                s -> assertThat(s).contains("below the 14-day minimum"),
                s -> assertThat(s).contains("BLOCKED verdict from scanner"),
                s -> assertThat(s).contains("Not queried on the last decision"));
        assertThat(steps.get(QUARANTINE).decisive()).isTrue();
    }

    @Test
    void malwareIsNamedAsSuch() throws Exception {
        seen("PUBLIC_VULN_MALWARE", "BLOCK", "malware");
        vulnerabilities("""
                [{"id":"MAL-2026-9","source":"OPENSSF","packageName":"left-pad","ecosystem":"npm","summary":"evil","cvssScore":null,
                  "publishedAt":null,"matchedVersions":[],"affectedRanges":[]}]""");

        StepLine vulns = steps(page("1.3.0")).get(VULNS);

        assertThat(vulns.name()).isEqualTo("Malware");
        assertThat(vulns.icon()).isEqualTo("✗");
        assertThat(vulns.summary()).contains("MAL-2026-9").contains("(always blocked)");
        assertThat(vulns.decisive()).isTrue();
    }

    @Test
    void missingInformationShowsADot() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        metadata(null, "[]");

        List<StepLine> steps = steps(page("1.3.0"));

        assertThat(steps.get(QUARANTINE)).satisfies(s -> {
            assertThat(s.icon()).isEqualTo("●");
            assertThat(s.summary()).contains("Publication date unknown");
        });
        assertThat(steps.get(EXTERNAL)).satisfies(s -> {
            assertThat(s.icon()).isEqualTo("●");
            assertThat(s.summary()).contains("No cached result for this version");
        });
    }

    @Test
    void aPendingExternalValidationShowsAnHourglass() throws Exception {
        seen("EXTERNAL_VALIDATION_PENDING", "BLOCK", "pending");
        config(SCANNER + ",\"external-validation.services.scanner.fail-open\":\"false\"}");
        validations(validation("PENDING"));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("⏳");
        assertThat(external.summary()).contains("scanner : PENDING");
        assertThat(external.decisive()).isTrue();
    }

    @Test
    void aPendingScanOfAFailOpenServiceDoesNotHoldTheRequest() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(SCANNER + "}");
        validations(validation("PENDING"));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("✓");
        assertThat(external.summary()).contains("scanner : PENDING");
    }

    @ParameterizedTest
    @CsvSource({
            "TIMEOUT, ASYNC, future, 'scan failed, re-triggered on the next request'",
            "PENDING, ASYNC, past, 'scan failed, re-triggered on the next request'",
            "ALLOWED, ASYNC, past, 'allow expired, new scan on the next request'"})
    void aScanWithoutValidVerdictHoldsTheRequestOfAFailClosedService(String status, String mode, String expiry, String hint)
            throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(CLOSED_SCANNER);
        validations(validation(status, mode, "past".equals(expiry) ? HOUR_AGO : IN_AN_HOUR));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("⏳");
        assertThat(external.summary()).contains("scanner : " + status + " (" + hint + ")")
                .contains("the proxy answers 429 until a verdict is returned");
    }

    @Test
    void aFailedScanOfAFailOpenServiceDoesNotHoldTheRequest() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(SCANNER + "}");
        validations(validation("TIMEOUT"));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("✓");
        assertThat(external.summary()).contains("scanner : TIMEOUT (scan failed").doesNotContain("429");
    }

    @Test
    void anExpiredSyncResultIsRescannedWithoutHoldingTheRequest() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(CLOSED_SCANNER);
        validations(validation("ALLOWED", "SYNC", HOUR_AGO));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("✓");
        assertThat(external.summary()).contains("scanner : ALLOWED (expired, the service is called again on the next request)");
    }

    @Test
    void aValidAllowOfAFailClosedServiceLetsTheVersionThrough() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(CLOSED_SCANNER);
        validations(validation("ALLOWED"));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("✓");
        assertThat(external.summary()).contains("scanner : ALLOWED").doesNotContain("(");
    }

    // ── Services of the proxy configuration ─────────────────────────────────────────────────

    /** Opening of a config answer with one enabled service, "scanner" (blocking and fail-open by default). */
    private static final String SCANNER = """
            {"external-validation.services.scanner.enabled":"true","external-validation.services.scanner.mode":"ASYNC\"""";

    /** The same "scanner", fail-closed : it holds requests back while it has no verdict. */
    private static final String CLOSED_SCANNER = SCANNER + ",\"external-validation.services.scanner.fail-open\":\"false\"}";

    @Test
    void aVerdictOfARemovedServiceIsIgnoredLikeTheProxyDoes() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(SCANNER + "}");
        verdicts("""
                [{"service":"oldscanner","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","reason":"bad","createdAt":"%s"}]
                """.formatted(NOW));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("●");
        assertThat(external.summary()).contains("No cached result for this version")
                .contains("(ignored by the proxy: oldscanner (service removed))");
    }

    @Test
    void aVerdictOfADisabledOrNonBlockingServiceDoesNotBlock() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config(SCANNER + """
                ,"external-validation.services.off.enabled":"false","external-validation.services.off.mode":"SYNC",
                 "external-validation.services.info.enabled":"true","external-validation.services.info.blocking":"false",
                 "external-validation.services.info.mode":"SYNC"}""");
        verdicts("""
                [{"service":"off","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","reason":"bad","createdAt":"%s"},
                 {"service":"info","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","reason":"bad","createdAt":"%s"}]
                """.formatted(NOW, NOW));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isNotEqualTo("✗");
        assertThat(external.summary()).contains("off (service disabled)").contains("info (non-blocking service)");
    }

    @Test
    void aVerdictOfAnActiveBlockingServiceBlocks() throws Exception {
        seen("EXTERNAL_VALIDATION", "BLOCK", "bad");
        config(SCANNER + "}");
        verdicts("""
                [{"service":"scanner","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","reason":"bad","createdAt":"%s"}]
                """.formatted(NOW));

        StepLine external = steps(page("1.3.0")).get(EXTERNAL);

        assertThat(external.icon()).isEqualTo("✗");
        assertThat(external.summary()).contains("BLOCKED verdict from scanner").doesNotContain("ignored");
    }

    @Test
    void noEnabledService() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"external-validation.services.off.enabled":"false","external-validation.services.off.mode":"SYNC"}""");

        assertThat(steps(page("1.3.0")).get(EXTERNAL).summary()).contains("No external validation service enabled on the proxy");
    }

    // ── API cache ───────────────────────────────────────────────────────────────────────────

    @Test
    void aValidCacheEntryDecidesAndLinksToTheCachePage() throws Exception {
        seen("API_CACHE", "ALLOW", null);
        search("[]", cacheEntry(true, "DEPS_DEV", false));

        Document page = page("1.3.0");
        List<StepLine> steps = steps(page);

        assertThat(steps.get(CACHE)).satisfies(s -> {
            assertThat(s.icon()).isEqualTo("✓");
            assertThat(s.summary()).isEqualTo("Cached allow verdict, still valid (origin: deps.dev)");
            assertThat(s.decisive()).isTrue();
        });
        assertThat(steps).extracting(StepLine::icon).containsExactly("●", "✓", "✓", "●", "○", "○", "●", "●");
        assertThat(page.select("ol.steps > li").get(CACHE).selectFirst("a").attr("href")).isEqualTo("/caches?eco=npm&q=left-pad");
    }

    @Test
    void anExpiredCacheEntryIsOnlyInformation() throws Exception {
        seen("OSV_LIVE", "BLOCK", "CVE-2099-1");
        search("[]", cacheEntry(false, "OSV_LIVE", true));

        StepLine cache = steps(page("1.3.0")).get(CACHE);

        assertThat(cache.icon()).isEqualTo("●");
        assertThat(cache.summary()).contains("Expired entry (block verdict, origin: OSV (live))")
                .contains("(the next request goes through the following steps again)");
        assertThat(cache.decisive()).isFalse();
    }

    @Test
    void aCacheDecisionWhoseEntryIsGoneCarriesANote() throws Exception {
        seen("API_CACHE", "BLOCK", "insecure according to OSV");

        StepLine cache = steps(page("1.3.0")).get(CACHE);

        assertThat(cache.icon()).isEqualTo("✗");
        assertThat(cache.summary()).contains("insecure according to OSV")
                .contains("(last decision; the entry has expired or been evicted since, so its origin");
        assertThat(cache.decisive()).isTrue();
    }

    @Test
    void noCacheEntry() throws Exception {
        seen("DEFAULT", "ALLOW", null);

        StepLine cache = steps(page("1.3.0")).get(CACHE);

        assertThat(cache.icon()).isEqualTo("●");
        assertThat(cache.summary()).isEqualTo("No entry for this version");
    }

    // ── Quarantine ──────────────────────────────────────────────────────────────────────────

    @Test
    void quarantineDisabled() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"quarantine.enabled":"false"}""");

        StepLine quarantine = steps(page("1.3.0")).get(QUARANTINE);

        assertThat(quarantine.icon()).isEqualTo("●");
        assertThat(quarantine.summary()).contains("Quarantine not enabled for this ecosystem");
    }

    @Test
    void quarantineDisabledForTheEcosystemOnly() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"quarantine.enabled":"true","quarantine.ecosystems.npm.enabled":"false","quarantine.default-min-age-days":"7"}""");

        assertThat(steps(page("1.3.0")).get(QUARANTINE).summary()).contains("Quarantine not enabled for this ecosystem");
    }

    @Test
    void quarantineTooRecent() throws Exception {
        seen("REGISTRY_QUARANTINE", "BLOCK", "too young");
        metadata(Instant.now().minus(3, ChronoUnit.DAYS).toString(), "[]");

        StepLine quarantine = steps(page("1.3.0")).get(QUARANTINE);

        assertThat(quarantine.icon()).isEqualTo("✗");
        assertThat(quarantine.summary()).contains("Published 3 day(s) ago — below the 14-day minimum");
        assertThat(quarantine.decisive()).isTrue();
    }

    @Test
    void quarantineOldEnoughUsesTheEcosystemMinimumThenTheDefault() throws Exception {
        seen("DEFAULT", "ALLOW", null);

        assertThat(steps(page("1.3.0")).get(QUARANTINE)).satisfies(s -> {
            assertThat(s.icon()).isEqualTo("✓");
            assertThat(s.summary()).contains("Published 30 day(s) ago — 14-day minimum met");
        });

        config("""
                {"quarantine.enabled":"true","quarantine.default-min-age-days":"7"}""");
        assertThat(steps(page("1.3.0")).get(QUARANTINE).summary()).contains("7-day minimum met");
    }

    @Test
    void quarantineWithAnUnknownConfigurationOnlyGivesTheAge() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("{}");

        StepLine quarantine = steps(page("1.3.0")).get(QUARANTINE);

        assertThat(quarantine.icon()).isEqualTo("●");
        assertThat(quarantine.summary()).contains("Published 30 day(s) ago — compare with the configured minimum age");
    }

    // ── Deprecation ─────────────────────────────────────────────────────────────────────────

    @Test
    void deprecationIsOnlyStoredForNpm() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"deprecation.enabled":"true","deprecation.ecosystems.pypi":"true"}""");

        StepLine deprecation = steps(page("pypi", "1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("●");
        assertThat(deprecation.summary()).contains("Yanked status read from the registry at decision time, not stored");
    }

    @Test
    void deprecationNotCheckedForTheEcosystem() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"deprecation.enabled":"true","deprecation.ecosystems.npm":"true"}""");

        StepLine deprecation = steps(page("maven", "1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("●");
        assertThat(deprecation.summary()).isEqualTo("Not checked for this ecosystem");
    }

    @Test
    void aYankedPypiVersionIsShownFromTheDecision() throws Exception {
        seen("REGISTRY_DEPRECATION", "BLOCK", "yanked: broken wheel");

        StepLine deprecation = steps(page("pypi", "1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("✗");
        assertThat(deprecation.summary()).contains("Deprecated version: yanked: broken wheel")
                .contains("(last decision; status read from the registry, not stored)");
        assertThat(deprecation.decisive()).isTrue();
    }

    // ── Severity threshold ──────────────────────────────────────────────────────────────────

    @Test
    void aVulnerabilityBelowTheThresholdDoesNotBlock() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        config("""
                {"severity-threshold.enabled":"true","severity-threshold.ecosystems.npm.max-allowed-severity":"HIGH",
                 "severity-threshold.ecosystems.npm.max-allowed-cvss":"9.0","severity-threshold.unknown-severity-action":"BLOCK"}""");
        vulnerabilities("""
                [{"id":"GHSA-LOW","source":"GHSA","packageName":"left-pad","ecosystem":"npm","summary":"meh","cvssScore":5.3,
                  "publishedAt":null,"matchedVersions":["1.3.0"],"affectedRanges":[]}]""");

        StepLine vulns = steps(page("1.3.0")).get(1);

        assertThat(vulns.icon()).isEqualTo("✓");
        assertThat(vulns.summary()).contains("GHSA-LOW").contains("below the threshold of the ecosystem: HIGH / CVSS 9.0");
    }

    @Test
    void aVulnerabilityAboveTheThresholdBlocks() throws Exception {
        seen("PUBLIC_VULN", "BLOCK", "bad");
        config("""
                {"severity-threshold.enabled":"true","severity-threshold.ecosystems.npm.max-allowed-severity":"HIGH",
                 "severity-threshold.ecosystems.npm.max-allowed-cvss":"9.0","severity-threshold.unknown-severity-action":"BLOCK"}""");
        vulnerabilities("""
                [{"id":"GHSA-LOW","source":"GHSA","packageName":"left-pad","ecosystem":"npm","summary":"meh","cvssScore":5.3,
                  "publishedAt":null,"matchedVersions":["1.3.0"],"affectedRanges":[]},
                 {"id":"GHSA-CRIT","source":"GHSA","packageName":"left-pad","ecosystem":"npm","summary":"bad","cvssScore":9.1,
                  "publishedAt":null,"matchedVersions":["1.3.0"],"affectedRanges":[]}]""");

        StepLine vulns = steps(page("1.3.0")).get(1);

        assertThat(vulns.icon()).isEqualTo("✗");
        assertThat(vulns.summary()).contains("(1 above the threshold of the ecosystem: HIGH / CVSS 9.0, or without a score)");
        assertThat(vulns.decisive()).isTrue();
    }

    @Test
    void aDeprecatedVersionWithoutReason() throws Exception {
        seen("REGISTRY_DEPRECATION", "BLOCK", "deprecated");
        metadata(MONTH_AGO, """
                [{"version":"1.3.0","reason":null},{"version":"1.2.0","reason":"other"}]""");

        StepLine deprecation = steps(page("1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("✗");
        assertThat(deprecation.summary()).isEqualTo("Deprecated version");
        assertThat(deprecation.decisive()).isTrue();
    }

    @Test
    void aDeprecationKnownOnlyFromTheLastDecisionCarriesANote() throws Exception {
        seen("REGISTRY_DEPRECATION", "BLOCK", "this package is no longer maintained");

        StepLine deprecation = steps(page("1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("✗");
        assertThat(deprecation.summary())
                .contains("Deprecated version: this package is no longer maintained")
                .contains("(last decision; not listed in the packument index, which may be outdated)");
        assertThat(deprecation.decisive()).isTrue();
    }

    @Test
    void aVersionThatIsNotDeprecated() throws Exception {
        seen("DEFAULT", "ALLOW", null);
        metadata(MONTH_AGO, """
                [{"version":"1.2.0","reason":"other"}]""");

        StepLine deprecation = steps(page("1.3.0")).get(DEPRECATION);

        assertThat(deprecation.icon()).isEqualTo("✓");
        assertThat(deprecation.summary()).contains("Not deprecated");
    }

    // ── Rendering helpers ───────────────────────────────────────────────────────────────────

    private Document page(String version) throws Exception {
        return page("npm", version);
    }

    private Document page(String ecosystem, String version) throws Exception {
        return render(get("/packages/view").param("eco", ecosystem).param("name", "left-pad").param("version", version), "en");
    }

    private static List<StepLine> steps(Document page) {
        return page.select("ol.steps > li").stream().map(PackagePageTest::step).toList();
    }

    private static StepLine step(Element li) {
        Element title = li.selectFirst("> b");
        Element body = li.selectFirst("> span");
        Element icon = body.selectFirst("> span.badge");
        String summary = body.text().substring(icon.text().length()).strip();
        return new StepLine(title.selectFirst("> span").text(), icon.text(), summary, li.hasClass("decisive"),
                title.selectFirst("span.badge.outline") != null);
    }

    // ── Proxy answers ───────────────────────────────────────────────────────────────────────

    private static void seen(String source, String verdict, String reason) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/audit/versions")).willReturn(okJson("""
                [{"version":"1.3.0","hits":2,"lastSeen":"%s","lastVerdict":"%s","lastSource":"%s","lastReason":%s}]
                """.formatted(NOW, verdict, source, reason == null ? "null" : "\"" + reason + "\""))));
    }

    private static void policy(String decision, String rules) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/policies/evaluate")).willReturn(okJson("""
                {"decision":"%s","matchingRules":%s}""".formatted(decision, rules))));
    }

    private static void vulnerabilities(String hits) {
        search(hits, "[]");
    }

    private static void search(String hits, String cacheEntries) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/packages/search")).willReturn(okJson("""
                {"companyPolicies":[],"publicVulnerabilities":%s,"apiCacheEntries":%s}""".formatted(hits, cacheEntries))));
    }

    private static String cacheEntry(boolean secure, String apiSource, boolean expired) {
        return """
                [{"packageName":"left-pad","ecosystem":"npm","version":"1.3.0","isSecure":%s,"apiSource":"%s","expiresAt":"%s",
                  "expired":%s}]""".formatted(secure, apiSource, NOW, expired);
    }

    private static void metadata(String publishedAt, String deprecations) {
        String published = publishedAt == null ? "[]" : "[{\"version\":\"1.3.0\",\"publishedAt\":\"" + publishedAt + "\"}]";
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/packages/metadata")).willReturn(okJson("""
                {"published":%s,"deprecations":%s}""".formatted(published, deprecations))));
    }

    private static String validation(String status) {
        return validation(status, "ASYNC", IN_AN_HOUR);
    }

    private static String validation(String status, String mode, String expiresAt) {
        return """
                [{"service":"scanner","ecosystem":"npm","packageName":"left-pad","version":"1.3.0","mode":"%s","status":"%s",
                  "reason":null,"createdAt":"%s","updatedAt":"%s","expiresAt":"%s"}]""".formatted(mode, status, NOW, NOW, expiresAt);
    }

    private static void validations(String entries) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/entries")).willReturn(okJson(entries)));
    }

    private static void verdicts(String verdicts) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/external-validation/verdicts")).willReturn(okJson(verdicts)));
    }

    private static void config(String properties) {
        PROXY.stubFor(WireMock.get(urlPathEqualTo("/api/admin/config")).willReturn(okJson("""
                {"properties":%s}""".formatted(properties))));
    }

    @Test
    void aVersionTheProxyDidNotLetThroughSaysWhatToDo() throws Exception {
        org.jsoup.nodes.Document page = render(get("/packages/view").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0"), "fr");

        org.jsoup.nodes.Element advice = page.selectFirst("section.advice");
        org.assertj.core.api.Assertions.assertThat(advice).isNotNull();
        org.assertj.core.api.Assertions.assertThat(advice.selectFirst("h3").text()).isEqualTo("Que faire ?");
        org.assertj.core.api.Assertions.assertThat(advice.select("li")).isNotEmpty();
    }

    @Test
    void theDecisionDetailsLoadTheAdviceSeparately() throws Exception {
        String html = mvc.perform(get("/packages/advice").param("eco", "npm").param("name", "left-pad").param("version", "1.3.0")
                        .header("HX-Request", "true")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user("viewer").roles("VIEWER")))
                .andReturn().getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8);

        org.assertj.core.api.Assertions.assertThat(html).contains("class=\"advice\"").doesNotContain("<html");
    }
}
