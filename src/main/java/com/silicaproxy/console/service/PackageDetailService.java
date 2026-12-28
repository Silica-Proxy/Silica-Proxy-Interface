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

package com.silicaproxy.console.service;

import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyDtos.ApiCacheHit;
import com.silicaproxy.console.client.ProxyDtos.PolicyEvaluationResponse;
import com.silicaproxy.console.client.ProxyDtos.SearchResult;
import com.silicaproxy.console.client.ProxyDtos.VulnerabilityHit;
import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.AdminDtos.BlockedVerdict;
import com.silicaproxy.console.client.AdminDtos.CacheEntry;
import com.silicaproxy.console.client.AdminDtos.Deprecation;
import com.silicaproxy.console.client.AdminDtos.PackageMetadata;
import com.silicaproxy.console.client.AdminDtos.PublishedVersion;
import com.silicaproxy.console.client.AdminDtos.SeverityMapping;
import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.config.ConsoleProperties;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Assembles the package page : what the proxy knows about a package and the elements behind the
 * decision for one of its versions. It does not replay the proxy's pipeline : it shows its inputs.
 */
@Service
public class PackageDetailService {

    private final ProxyApiClient api;
    private final ProxyAdminClient admin;
    private final int historyDays;

    public PackageDetailService(ProxyApiClient api, ProxyAdminClient admin, ConsoleProperties properties) {
        this.api = api;
        this.admin = admin;
        this.historyDays = Math.max(1, properties.audit().maxRangeDays());
    }

    /**
     * One element of the decision : a pipeline step and what the data says for this version.
     * {@code tone} : allow, block, retry, malware, info, muted.
     */
    public record Step(String name, String tone, String summary, @Nullable String link, @Nullable String note, boolean decisive,
                      boolean afterDecisive) {
        public Step(String name, String tone, String summary, @Nullable String link, @Nullable String note) {
            this(name, tone, summary, link, note, false, false);
        }

        public Step(String name, String tone, String summary, @Nullable String link) {
            this(name, tone, summary, link, null, false, false);
        }

        Step asDecisive() {
            return new Step(name, tone, summary, link, note, true, false);
        }

        /** Shown for information : the pipeline stopped before this step on the last decision. */
        Step asAfterDecisive() {
            return new Step(name, tone, summary, link, note, false, true);
        }
    }

    /**
     * The package page.
     */
    public record PackageDetail(
            String ecosystem,
            String packageName,
            @Nullable String version,
            List<VersionSeen> versionsSeen,
            @Nullable VersionSeen selectedSeen,
            List<Step> steps,
            @Nullable SearchResult search,
            @Nullable PolicyEvaluationResponse evaluation,
            List<PublishedVersion> published,
            List<Deprecation> deprecations,
            List<CacheEntry> validations,
            List<BlockedVerdict> blockedVerdicts,
            List<AuditRow> recentDecisions,
            List<String> errors,
            int historyDays,
            List<NextSteps.Advice> advice) {

        public PackageDetail {
            versionsSeen = List.copyOf(versionsSeen);
            steps = List.copyOf(steps);
            published = List.copyOf(published);
            deprecations = List.copyOf(deprecations);
            validations = List.copyOf(validations);
            blockedVerdicts = List.copyOf(blockedVerdicts);
            recentDecisions = List.copyOf(recentDecisions);
            errors = List.copyOf(errors);
            advice = List.copyOf(advice);
        }

        public @Nullable Instant publishedAt(String v) {
            return published.stream().filter(p -> p.version().equals(v)).map(PublishedVersion::publishedAt).findFirst().orElse(null);
        }
    }

    public PackageDetail load(String ecosystem, String packageName, @Nullable String requestedVersion) {
        Instant now = Instant.now();
        Instant from = now.minus(Duration.ofDays(historyDays));
        List<String> errors = new ArrayList<>();
        List<VersionSeen> seen = admin.versionsSeen(ecosystem, packageName, from, 100);
        String version = requestedVersion != null && !requestedVersion.isBlank()
                ? requestedVersion.strip()
                : seen.stream().findFirst().map(VersionSeen::version).orElse(null);
        VersionSeen selectedSeen = version == null ? null
                : seen.stream().filter(s -> s.version().equals(version)).findFirst().orElse(null);

        SearchResult search = null;
        try {
            search = api.searchPackage(ecosystem, packageName, version);
        } catch (ProxyApiException e) {
            errors.add(I18n.t("package.error.search", e.getMessage()));
        }
        PolicyEvaluationResponse evaluation = null;
        if (version != null) {
            try {
                evaluation = api.evaluatePolicy(ecosystem, packageName, version);
            } catch (ProxyApiException e) {
                errors.add(I18n.t("package.error.evaluation", e.getMessage()));
            }
        }
        PackageMetadata metadata = admin.packageMetadata(ecosystem, packageName);
        List<PublishedVersion> published = metadata.publishedOrEmpty();
        List<Deprecation> deprecations = metadata.deprecationsOrEmpty();
        List<CacheEntry> validations = admin.validationEntries(ecosystem, packageName);
        List<BlockedVerdict> verdicts = admin.blockedVerdictsFor(ecosystem, packageName);
        AuditFilter filter = new AuditFilter(from, now, null, null, ecosystem, "=" + packageName, null, null);
        List<AuditRow> recent = admin.decisions(filter, null, 20).rowsOrEmpty();
        ProxyRules rules = proxyRules();
        ProxyRules.Threshold threshold = rules.threshold(ecosystem, severityMappings());

        PackageDetail partial = new PackageDetail(ecosystem, packageName, version, seen, selectedSeen, List.of(), search,
                evaluation, published, deprecations, validations, verdicts, recent, errors, historyDays, List.of());
        List<Step> steps = version == null ? List.of() : steps(partial, version, now, rules, threshold);
        List<NextSteps.Advice> advice = NextSteps.advise(partial, rules, threshold, now);
        return new PackageDetail(ecosystem, packageName, version, seen, selectedSeen, steps, search, evaluation, published,
                deprecations, validations, verdicts, recent, errors, historyDays, advice);
    }

    private static List<Step> steps(PackageDetail d, String version, Instant now, ProxyRules rules,
                                    ProxyRules.@Nullable Threshold threshold) {
        VersionSeen last = d.selectedSeen();
        String lastSource = last == null ? null : last.lastSource();
        int decisive = last == null ? -1 : decisiveIndex(lastSource, last.lastReason());
        // Fail-open on a registry error : the proxy skips deprecation and quarantine, then still runs the external
        // validation services and (unless disabled) the live APIs, none of which blocked.
        boolean registryFailOpen = last != null && "REGISTRY_ERROR".equals(lastSource) && "ALLOW".equals(last.lastVerdict());
        List<Step> steps = new ArrayList<>();
        steps.add(policyStep(d.evaluation()));
        steps.add(vulnerabilityStep(d.search(), version, threshold));
        steps.add(apiCacheStep(d.search(), d.ecosystem(), d.packageName(), version, last, rules.allowVerdictCached()));
        steps.add(registryStep(last));
        if (registryFailOpen) {
            steps.add(skippedStep(I18n.t("step.deprecation")));
            steps.add(skippedStep(I18n.t("step.quarantine")));
        } else {
            steps.add(deprecationStep(d.deprecations(), d.ecosystem(), version, last, rules.deprecationChecked(d.ecosystem())));
            steps.add(quarantineStep(d.publishedAt(version), now, rules.quarantineMinAgeDays(d.ecosystem())));
        }
        steps.add(externalValidationStep(d.validations(), d.blockedVerdicts(), version, rules.externalServices(), now));
        steps.add(registryFailOpen ? liveStepAfterRegistryFailOpen(rules.liveSources(), rules.vulnerabilitiesCheckedOnRegistryError())
                : liveStep(last, decisive, rules.liveSources()));
        if (decisive >= 0) {
            steps.set(decisive, steps.get(decisive).asDecisive());
            if (!registryFailOpen) {
                for (int i = decisive + 1; i < steps.size(); i++) {
                    steps.set(i, steps.get(i).asAfterDecisive());
                }
            }
        }
        return steps;
    }

    static final int STEP_POLICY = 0;
    static final int STEP_VULNS = 1;
    static final int STEP_CACHE = 2;
    static final int STEP_REGISTRY = 3;
    static final int STEP_DEPRECATION = 4;
    static final int STEP_QUARANTINE = 5;
    static final int STEP_EXTERNAL = 6;
    static final int STEP_LIVE = 7;

    /** Start of the proxy's reason when the live vulnerability APIs (not the registry) rate-limit it. */
    private static final String LIVE_APIS_THROTTLED = "External vulnerability APIs";

    /** Index in the steps list of the pipeline step that produced the last decision, or -1. */
    static int decisiveIndex(@Nullable String source) {
        return decisiveIndex(source, null);
    }

    /**
     * Index of the deciding step. {@code UPSTREAM_THROTTLED} is produced either by the registry lookup or by the
     * live APIs : the proxy's reason tells them apart.
     */
    static int decisiveIndex(@Nullable String source, @Nullable String reason) {
        if (source == null) {
            return -1;
        }
        if (source.equals("COMPANY_POLICY")) {
            return STEP_POLICY;
        }
        if (source.startsWith("PUBLIC_VULN")) {
            return STEP_VULNS;
        }
        return switch (source) {
            case "API_CACHE" -> STEP_CACHE;
            case "REGISTRY_NOT_FOUND", "REGISTRY_ERROR" -> STEP_REGISTRY;
            case "UPSTREAM_THROTTLED" -> reason != null && reason.startsWith(LIVE_APIS_THROTTLED) ? STEP_LIVE : STEP_REGISTRY;
            case "REGISTRY_DEPRECATION" -> STEP_DEPRECATION;
            case "REGISTRY_QUARANTINE" -> STEP_QUARANTINE;
            case "OSV_LIVE", "DEPS_DEV", "API_FALLBACK_ERROR", "DEFAULT" -> STEP_LIVE;
            default -> source.startsWith("EXTERNAL_VALIDATION") ? STEP_EXTERNAL : -1;
        };
    }

    /** Lookup of the publication date (and deprecated / yanked status) on the upstream registry. */
    private static Step registryStep(@Nullable VersionSeen last) {
        String name = I18n.t("step.registry");
        String source = last == null ? null : last.lastSource();
        if (source != null && decisiveIndex(source, last.lastReason()) == STEP_REGISTRY) {
            String reason = last.lastReason();
            return switch (source) {
                case "REGISTRY_NOT_FOUND" -> new Step(name, "block", reason != null ? reason : I18n.t("step.registry.notFound"),
                        "/configuration", I18n.t("step.registry.notFound.note"));
                case "UPSTREAM_THROTTLED" -> new Step(name, "retry", reason != null ? reason : I18n.t("step.registry.throttled"),
                        "/system", I18n.t(last.outcome().observed() ? "step.observed.throttled.note" : "step.registry.throttled.note"));
                default -> "ALLOW".equals(last.lastVerdict())
                        ? new Step(name, "allow", reason != null ? reason : I18n.t("step.registry.failOpen"), "/configuration",
                                I18n.t("step.registry.failOpen.note"))
                        : new Step(name, "block", reason != null ? reason : I18n.t("step.registry.failClosed"), "/configuration");
            };
        }
        return new Step(name, "info", I18n.t("step.registry.lookup"), null);
    }

    private static Step skippedStep(String name) {
        return new Step(name, "muted", I18n.t("step.skipped.registryError"), null);
    }

    private static boolean isLiveSource(@Nullable String source) {
        return "OSV_LIVE".equals(source) || "DEPS_DEV".equals(source);
    }

    /** Verdict of OSV / deps.dev kept in the API cache for this version : when valid, the live APIs are not queried. */
    private static Step apiCacheStep(@Nullable SearchResult search, String ecosystem, String packageName, String version,
                                     @Nullable VersionSeen last, @Nullable Boolean allowCached) {
        String name = I18n.t("step.cache");
        String link = "/caches?eco=" + URLEncoder.encode(ecosystem, StandardCharsets.UTF_8)
                + "&q=" + URLEncoder.encode(packageName, StandardCharsets.UTF_8);
        if (search == null) {
            return new Step(name, "muted", I18n.t("step.cache.unavailable"), link);
        }
        Optional<ApiCacheHit> hit = search.cacheEntries().stream().filter(e -> e.version().equals(version)).findFirst();
        if (hit.isPresent()) {
            ApiCacheHit e = hit.get();
            String origin = e.apiSource() == null ? "?" : new DecisionSourceCatalog().label(e.apiSource());
            if (e.expired()) {
                return new Step(name, "info", I18n.t(e.secure() ? "step.cache.expired.allowed" : "step.cache.expired.blocked", origin),
                        link, I18n.t("step.cache.expired.note"));
            }
            return new Step(name, e.secure() ? "allow" : "block",
                    I18n.t(e.secure() ? "step.cache.allowed" : "step.cache.blocked", origin), link);
        }
        if (last != null && "API_CACHE".equals(last.lastSource())) {
            // The proxy answered from an entry that has expired or been evicted since.
            return new Step(name, last.blocking() ? "block" : "allow",
                    last.lastReason() != null ? last.lastReason() : I18n.t("step.cache.decisionOnly"), link,
                    I18n.t("step.cache.decisionOnly.note"));
        }
        if (Boolean.FALSE.equals(allowCached)) {
            return new Step(name, "info", I18n.t("step.cache.none"), link, I18n.t("step.cache.allowNotCached"));
        }
        return new Step(name, "info", I18n.t("step.cache.none"), link);
    }

    /** Last step of the proxy pipeline : not stored locally, only visible through the decision itself. */
    private static Step liveStep(@Nullable VersionSeen last, int decisive, @Nullable List<String> sources) {
        String lastSource = last == null ? null : last.lastSource();
        if (last != null && decisive == STEP_LIVE && !isLiveSource(lastSource)) {
            String reason = last.lastReason();
            boolean block = last.blocking();
            return switch (String.valueOf(lastSource)) {
                case "DEFAULT" -> new Step(I18n.t("step.live"), "allow", I18n.t("step.live.default"), "/configuration");
                case "UPSTREAM_THROTTLED" -> new Step(I18n.t("step.live"), "retry",
                        reason != null ? reason : I18n.t("step.live.throttled"), "/system",
                        I18n.t(last.outcome().observed() ? "step.observed.throttled.note" : "step.live.throttled.note"));
                default -> new Step(I18n.t("step.live"), block ? "block" : "allow",
                        reason != null ? reason : I18n.t("step.live.failed"), "/configuration",
                        I18n.t(block ? "step.live.failed.closed" : "step.live.failed.open"));
            };
        }
        if (sources != null && sources.isEmpty()) {
            return new Step(I18n.t("step.live"), "muted", I18n.t("step.live.disabled"), "/configuration", I18n.t("step.live.note"));
        }
        if (last != null && isLiveSource(last.lastSource())) {
            boolean block = last.blocking();
            return new Step(I18n.t("step.live"), block ? "block" : "allow",
                    last.lastReason() != null ? last.lastReason() : I18n.t("step.live.source." + last.lastSource()),
                    null, I18n.t("step.live.note"));
        }
        return new Step(I18n.t("step.live"), "muted",
                decisive >= 0 ? I18n.t("step.live.notQueried") : I18n.t("step.live.unknown"), null,
                sources == null ? I18n.t("step.live.note")
                        : I18n.t("step.live.note") + " " + I18n.t("step.live.enabled", String.join(", ", sources)));
    }

    /** Live step of a fail-open on registry error : queried unless disabled, and none of them blocked. */
    private static Step liveStepAfterRegistryFailOpen(@Nullable List<String> sources, @Nullable Boolean checked) {
        if (sources != null && sources.isEmpty()) {
            return new Step(I18n.t("step.live"), "muted", I18n.t("step.live.disabled"), "/configuration");
        }
        if (Boolean.FALSE.equals(checked)) {
            return new Step(I18n.t("step.live"), "muted", I18n.t("step.live.registryError.skipped"), "/configuration");
        }
        return new Step(I18n.t("step.live"), checked == null ? "info" : "allow",
                I18n.t(checked == null ? "step.live.registryError.unknown" : "step.live.registryError.passed"), "/configuration",
                I18n.t("step.live.registryError.note"));
    }

    private static Step policyStep(@Nullable PolicyEvaluationResponse evaluation) {
        if (evaluation == null) {
            return new Step(I18n.t("step.policy"), "muted", I18n.t("step.policy.unavailable"), "/policies");
        }
        Optional<String> winner = evaluation.rules().stream().filter(r -> r.wins())
                .map(r -> r.packageName() + " @ " + r.versionPattern() + (r.reason() == null ? "" : " — " + r.reason()))
                .findFirst();
        return switch (evaluation.decision()) {
            case "BLOCKED" -> new Step(I18n.t("step.policy"), "block", I18n.t("step.policy.blocked", winner.orElse("?")), "/policies");
            case "ALLOWED" -> new Step(I18n.t("step.policy"), "allow", I18n.t("step.policy.allowed", winner.orElse("?")), "/policies");
            default -> new Step(I18n.t("step.policy"), "info", I18n.t("step.policy.none"), "/policies");
        };
    }

    private static Step vulnerabilityStep(@Nullable SearchResult search, String version, ProxyRules.@Nullable Threshold threshold) {
        if (search == null) {
            return new Step(I18n.t("step.vulns"), "muted", I18n.t("step.vulns.unavailable"), null);
        }
        List<VulnerabilityHit> hits = search.vulnerabilities().stream()
                .filter(v -> v.matchedVersions() == null || v.matchedVersions().isEmpty() || v.matchedVersions().contains(version))
                .toList();
        if (hits.isEmpty()) {
            return new Step(I18n.t("step.vulns"), "allow", I18n.t("step.vulns.none"), null);
        }
        boolean malware = hits.stream().anyMatch(PackageDetailService::isMalware);
        double maxScore = hits.stream().map(VulnerabilityHit::cvssScore).filter(s -> s != null).mapToDouble(Double::doubleValue)
                .max().orElse(Double.NaN);
        String ids = String.join(", ", hits.stream().limit(4).map(VulnerabilityHit::id).toList()) + (hits.size() > 4 ? "…" : "");
        String summary = Double.isNaN(maxScore)
                ? I18n.t("step.vulns.found", hits.size(), ids)
                : I18n.t("step.vulns.foundCvss", hits.size(), String.valueOf(maxScore), ids);
        String link = "/vulnerabilities/" + hits.getFirst().id();
        if (malware) {
            return new Step(I18n.t("step.malware"), "malware", summary + " " + I18n.t("step.malware.always"), link);
        }
        if (threshold == null) {
            return new Step(I18n.t("step.vulns"), "block", summary + " " + I18n.t("step.vulns.threshold"), link);
        }
        List<VulnerabilityHit> blocking = hits.stream().filter(h -> threshold.blocks(h.cvssScore(), false)).toList();
        if (blocking.isEmpty()) {
            // Known advisories, all under the threshold of the ecosystem : the proxy lets the version through.
            return new Step(I18n.t("step.vulns"), "allow", summary, link,
                    threshold.enabled()
                            ? I18n.t("step.vulns.belowThreshold", threshold.maxSeverity(), String.valueOf(threshold.maxCvss()))
                            : I18n.t("step.vulns.thresholdDisabled"));
        }
        return new Step(I18n.t("step.vulns"), "block", summary, "/vulnerabilities/" + blocking.getFirst().id(),
                I18n.t("step.vulns.aboveThreshold", blocking.size(), threshold.maxSeverity(), String.valueOf(threshold.maxCvss())));
    }

    private static boolean isMalware(VulnerabilityHit v) {
        return v.id().startsWith("MAL-") || "OPENSSF".equals(v.source());
    }

    private static Step deprecationStep(List<Deprecation> deprecations, String ecosystem, String version,
                                        @Nullable VersionSeen lastDecision, @Nullable Boolean checked) {
        String name = I18n.t("step.deprecation");
        Optional<Deprecation> stored = "npm".equals(ecosystem)
                ? deprecations.stream().filter(d -> d.version().equals(version)).findFirst()
                : Optional.empty();
        if (lastDecision != null && "REGISTRY_DEPRECATION".equals(lastDecision.lastSource()) && stored.isEmpty()) {
            // The proxy blocked on a deprecation (npm) or a yank (PyPI) the console has no stored trace of.
            return new Step(name, "block", I18n.t("step.deprecation.decisionOnly", lastDecision.lastReason() == null ? "?" : lastDecision.lastReason()),
                    null, I18n.t("npm".equals(ecosystem) ? "step.deprecation.decisionOnly.note" : "step.deprecation.decisionOnly.liveNote"));
        }
        if (Boolean.FALSE.equals(checked)) {
            return new Step(name, "muted", I18n.t("step.deprecation.unchecked"), "/configuration");
        }
        if (!"npm".equals(ecosystem)) {
            // PyPI : the yanked flag is read from the registry at decision time, never stored.
            return new Step(name, "muted", I18n.t("step.deprecation.notStored"), null);
        }
        return stored
                .map(d -> new Step(name, "block",
                        d.reason() == null ? I18n.t("step.deprecation.yes") : I18n.t("step.deprecation.yesReason", d.reason()), null))
                .orElseGet(() -> new Step(name, "allow", I18n.t("step.deprecation.no"), null));
    }

    /** The proxy's effective configuration ; empty (rules unknown) when it cannot be read. */
    private ProxyRules proxyRules() {
        try {
            return new ProxyRules(admin.config().propertiesOrEmpty());
        } catch (ProxyApiException e) {
            return new ProxyRules(java.util.Map.of());
        }
    }

    /** CVSS bounds of the severity levels, which set the threshold floor ; empty = the proxy's defaults. */
    private List<SeverityMapping> severityMappings() {
        try {
            return admin.severityMappings();
        } catch (ProxyApiException e) {
            return List.of();
        }
    }

    private static Step quarantineStep(@Nullable Instant publishedAt, Instant now, @Nullable Integer minAgeDays) {
        if (minAgeDays != null && minAgeDays == 0) {
            return new Step(I18n.t("step.quarantine"), "muted", I18n.t("step.quarantine.disabled"), "/configuration");
        }
        if (publishedAt == null) {
            return new Step(I18n.t("step.quarantine"), "muted", I18n.t("step.quarantine.unknown"), "/configuration");
        }
        long days = Duration.between(publishedAt, now).toDays();
        if (minAgeDays == null) {
            return new Step(I18n.t("step.quarantine"), "info", I18n.t("step.quarantine.age", days), "/configuration");
        }
        return days < minAgeDays
                ? new Step(I18n.t("step.quarantine"), "block", I18n.t("step.quarantine.tooYoung", days, minAgeDays), "/configuration")
                : new Step(I18n.t("step.quarantine"), "allow", I18n.t("step.quarantine.old", days, minAgeDays), "/configuration");
    }

    /**
     * What a cached external validation entry means for the next request, as the proxy reads it
     * ({@code ExternalValidationService.checkSyncService / checkAsyncService}).
     */
    enum EntryState {
        /** Valid ALLOWED : the service lets the version through. */
        ALLOWED(false, null),
        /** Valid PENDING : a scan is running ; held back by a blocking fail-closed service. */
        PENDING(true, null),
        /** Async TIMEOUT or expired PENDING : the scan failed, re-triggered ; UNAVAILABLE for a fail-closed service. */
        UNAVAILABLE(true, "step.external.state.unavailable"),
        /** Async expired ALLOWED : a new scan is triggered ; PENDING for a fail-closed service. */
        RETRIGGER(true, "step.external.state.retrigger"),
        /** Sync entry that is no longer valid : the service is called again on the next request. */
        RESCAN(false, "step.external.state.rescan"),
        /** Status the console does not know. */
        UNKNOWN(false, null);

        final boolean holdsWhenClosed;
        final @Nullable String hint;

        EntryState(boolean holdsWhenClosed, @Nullable String hint) {
            this.holdsWhenClosed = holdsWhenClosed;
            this.hint = hint;
        }

        static EntryState of(CacheEntry e, Instant now) {
            boolean valid = e.expiresAt() == null || e.expiresAt().isAfter(now);
            boolean sync = "SYNC".equalsIgnoreCase(e.mode());
            return switch (e.status()) {
                case "ALLOWED" -> valid ? ALLOWED : sync ? RESCAN : RETRIGGER;
                case "PENDING" -> valid ? PENDING : sync ? RESCAN : UNAVAILABLE;
                case "TIMEOUT" -> sync ? RESCAN : UNAVAILABLE;
                default -> UNKNOWN;
            };
        }
    }

    private static String describe(CacheEntry e, EntryState state) {
        String text = e.service() + " : " + e.status();
        return state.hint == null ? text : text + " (" + I18n.t(state.hint) + ")";
    }

    private static @Nullable String joinNotes(@Nullable String first, @Nullable String second) {
        if (first == null) {
            return second;
        }
        return second == null ? first : first + " " + second;
    }

    private static Step externalValidationStep(List<CacheEntry> validations, List<BlockedVerdict> verdicts, String version,
                                               java.util.@Nullable Map<String, ProxyRules.ExternalService> services, Instant now) {
        String name = I18n.t("step.external");
        String link = "/external-validation";
        List<BlockedVerdict> blocked = verdicts.stream().filter(v -> v.version().equals(version)).toList();
        List<CacheEntry> entries = validations.stream().filter(v -> v.version().equals(version)).toList();
        if (services == null) {
            // Configuration unknown : show the stored data, without knowing which services hold requests back.
            if (!blocked.isEmpty()) {
                return new Step(name, "block", I18n.t("step.external.blocked", String.join(", ",
                        blocked.stream().map(BlockedVerdict::service).toList())), link);
            }
            if (entries.isEmpty()) {
                return new Step(name, "info", I18n.t("step.external.none"), link);
            }
            boolean pending = entries.stream().anyMatch(e -> EntryState.of(e, now).holdsWhenClosed);
            return new Step(name, pending ? "retry" : "allow",
                    String.join(", ", entries.stream().map(e -> describe(e, EntryState.of(e, now))).toList()), link);
        }
        // Only what the proxy reads : verdicts of enabled blocking services, state of enabled services.
        List<String> ignored = new ArrayList<>();
        java.util.function.Predicate<String> counts = service -> {
            ProxyRules.ExternalService s = services.get(service);
            String why = s == null ? "removed" : s.ignoredBecause();
            if (why != null && !ignored.contains(service + " (" + I18n.t("step.external.ignored." + why) + ")")) {
                ignored.add(service + " (" + I18n.t("step.external.ignored." + why) + ")");
            }
            return why == null;
        };
        List<BlockedVerdict> enforced = blocked.stream().filter(v -> counts.test(v.service())).toList();
        List<CacheEntry> active = entries.stream()
                .filter(e -> services.containsKey(e.service()) && services.get(e.service()).enabled())
                .toList();
        entries.stream().filter(e -> !active.contains(e)).forEach(e -> counts.test(e.service()));
        String note = ignored.isEmpty() ? null : I18n.t("step.external.ignoredNote", String.join(", ", ignored));
        if (!enforced.isEmpty()) {
            return new Step(name, "block", I18n.t("step.external.blocked", String.join(", ",
                    enforced.stream().map(BlockedVerdict::service).toList())), link, note);
        }
        if (services.values().stream().noneMatch(ProxyRules.ExternalService::enabled)) {
            return new Step(name, "muted", I18n.t("step.external.noService"), "/configuration", note);
        }
        if (active.isEmpty()) {
            return new Step(name, "info", I18n.t("step.external.none"), link, note);
        }
        // Without a verdict (scan running, failed or to be redone), only a blocking fail-closed service holds the
        // request back (429) ; any other one lets it through to the live APIs.
        boolean holding = active.stream()
                .anyMatch(e -> EntryState.of(e, now).holdsWhenClosed && services.get(e.service()).closed());
        return new Step(name, holding ? "retry" : "allow",
                String.join(", ", active.stream().map(e -> describe(e, EntryState.of(e, now))).toList()), link,
                holding ? joinNotes(I18n.t("step.external.holding"), note) : note);
    }
}
