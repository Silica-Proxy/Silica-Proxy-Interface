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
import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.config.ConsoleProperties;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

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
            int historyDays) {

        public PackageDetail {
            versionsSeen = List.copyOf(versionsSeen);
            steps = List.copyOf(steps);
            published = List.copyOf(published);
            deprecations = List.copyOf(deprecations);
            validations = List.copyOf(validations);
            blockedVerdicts = List.copyOf(blockedVerdicts);
            recentDecisions = List.copyOf(recentDecisions);
            errors = List.copyOf(errors);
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
        Integer minAgeDays = quarantineMinAgeDays(ecosystem);

        PackageDetail partial = new PackageDetail(ecosystem, packageName, version, seen, selectedSeen, List.of(), search,
                evaluation, published, deprecations, validations, verdicts, recent, errors, historyDays);
        List<Step> steps = version == null ? List.of() : steps(partial, version, now, minAgeDays);
        return new PackageDetail(ecosystem, packageName, version, seen, selectedSeen, steps, search, evaluation, published,
                deprecations, validations, verdicts, recent, errors, historyDays);
    }

    private static List<Step> steps(PackageDetail d, String version, Instant now, @Nullable Integer minAgeDays) {
        List<Step> steps = new ArrayList<>();
        steps.add(policyStep(d.evaluation()));
        steps.add(vulnerabilityStep(d.search(), version));
        steps.add(deprecationStep(d.deprecations(), d.ecosystem(), version, d.selectedSeen()));
        steps.add(quarantineStep(d.publishedAt(version), now, minAgeDays));
        steps.add(externalValidationStep(d.validations(), d.blockedVerdicts(), version));
        VersionSeen last = d.selectedSeen();
        if (last != null && isLiveSource(last.lastSource())) {
            // Last step of the proxy pipeline : not stored locally, only visible through the decision itself.
            boolean block = "BLOCK".equals(last.lastVerdict());
            steps.add(new Step(I18n.t("step.live"), block ? "block" : "allow",
                    last.lastReason() != null ? last.lastReason() : I18n.t("step.live.source." + last.lastSource()),
                    null, I18n.t("step.live.note")));
        }
        int decisive = decisiveIndex(d.selectedSeen() == null ? null : d.selectedSeen().lastSource());
        if (decisive >= 0) {
            steps.set(decisive, steps.get(decisive).asDecisive());
            for (int i = decisive + 1; i < steps.size(); i++) {
                steps.set(i, steps.get(i).asAfterDecisive());
            }
        }
        return steps;
    }

    private static boolean isLiveSource(@Nullable String source) {
        return "OSV_LIVE".equals(source) || "DEPS_DEV".equals(source);
    }

    /** Index in the steps list of the pipeline step that produced the last decision, or -1. */
    private static int decisiveIndex(@Nullable String source) {
        if (source == null) {
            return -1;
        }
        if (source.equals("COMPANY_POLICY")) {
            return 0;
        }
        if (source.startsWith("PUBLIC_VULN")) {
            return 1;
        }
        return switch (source) {
            case "OSV_LIVE", "DEPS_DEV" -> 5;
            case "REGISTRY_DEPRECATION" -> 2;
            case "REGISTRY_QUARANTINE" -> 3;
            default -> source.startsWith("EXTERNAL_VALIDATION") ? 4 : -1;
        };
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

    private static Step vulnerabilityStep(@Nullable SearchResult search, String version) {
        if (search == null) {
            return new Step(I18n.t("step.vulns"), "muted", I18n.t("step.vulns.unavailable"), null);
        }
        List<VulnerabilityHit> hits = search.vulnerabilities().stream()
                .filter(v -> v.matchedVersions() == null || v.matchedVersions().isEmpty() || v.matchedVersions().contains(version))
                .toList();
        if (hits.isEmpty()) {
            return new Step(I18n.t("step.vulns"), "allow", I18n.t("step.vulns.none"), null);
        }
        boolean malware = hits.stream().anyMatch(v -> v.id().startsWith("MAL-") || "OPENSSF".equals(v.source()));
        double maxScore = hits.stream().map(VulnerabilityHit::cvssScore).filter(s -> s != null).mapToDouble(Double::doubleValue)
                .max().orElse(Double.NaN);
        String ids = String.join(", ", hits.stream().limit(4).map(VulnerabilityHit::id).toList()) + (hits.size() > 4 ? "…" : "");
        String summary = Double.isNaN(maxScore)
                ? I18n.t("step.vulns.found", hits.size(), ids)
                : I18n.t("step.vulns.foundCvss", hits.size(), String.valueOf(maxScore), ids);
        return new Step(malware ? I18n.t("step.malware") : I18n.t("step.vulns"), malware ? "malware" : "block",
                summary + " " + (malware ? I18n.t("step.malware.always") : I18n.t("step.vulns.threshold")),
                "/vulnerabilities/" + hits.getFirst().id());
    }

    private static Step deprecationStep(List<Deprecation> deprecations, String ecosystem, String version, @Nullable VersionSeen lastDecision) {
        if (!"npm".equals(ecosystem)) {
            return new Step(I18n.t("step.deprecation"), "muted", I18n.t("step.deprecation.npmOnly"), null);
        }
        return deprecations.stream().filter(d -> d.version().equals(version)).findFirst()
                .map(d -> new Step(I18n.t("step.deprecation"), "block",
                        d.reason() == null ? I18n.t("step.deprecation.yes") : I18n.t("step.deprecation.yesReason", d.reason()), null))
                .orElseGet(() -> lastDecision != null && "REGISTRY_DEPRECATION".equals(lastDecision.lastSource())
                        // The proxy blocked on a deprecation the stored index does not (or no longer) list.
                        ? new Step(I18n.t("step.deprecation"), "block",
                                I18n.t("step.deprecation.decisionOnly", lastDecision.lastReason() == null ? "?" : lastDecision.lastReason()), null,
                                I18n.t("step.deprecation.decisionOnly.note"))
                        : new Step(I18n.t("step.deprecation"), "allow", I18n.t("step.deprecation.no"), null));
    }

    /**
     * Minimum age (days) enforced by the quarantine for this ecosystem ; {@code 0} when the quarantine does not apply,
     * {@code null} when the configuration is unknown.
     */
    private @Nullable Integer quarantineMinAgeDays(String ecosystem) {
        try {
            java.util.Map<String, String> v = admin.config().propertiesOrEmpty();
            if (v.isEmpty()) {
                return null;
            }
            if (!"true".equals(v.get("quarantine.enabled")) || "false".equals(v.get("quarantine.ecosystems." + ecosystem + ".enabled"))) {
                return 0;
            }
            String days = v.getOrDefault("quarantine.ecosystems." + ecosystem + ".min-age-days", v.get("quarantine.default-min-age-days"));
            return days == null ? null : Integer.valueOf(days.strip());
        } catch (ProxyApiException | NumberFormatException e) {
            return null;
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

    private static Step externalValidationStep(List<CacheEntry> validations, List<BlockedVerdict> verdicts, String version) {
        List<BlockedVerdict> blocked = verdicts.stream().filter(v -> v.version().equals(version)).toList();
        if (!blocked.isEmpty()) {
            return new Step(I18n.t("step.external"), "block", I18n.t("step.external.blocked", String.join(", ",
                    blocked.stream().map(BlockedVerdict::service).toList())), "/external-validation");
        }
        List<CacheEntry> entries = validations.stream().filter(v -> v.version().equals(version)).toList();
        if (entries.isEmpty()) {
            return new Step(I18n.t("step.external"), "info", I18n.t("step.external.none"), "/external-validation");
        }
        boolean pending = entries.stream().anyMatch(e -> "PENDING".equals(e.status()));
        return new Step(I18n.t("step.external"), pending ? "retry" : "allow",
                String.join(", ", entries.stream().map(e -> e.service() + " : " + e.status()).toList()), "/external-validation");
    }
}
