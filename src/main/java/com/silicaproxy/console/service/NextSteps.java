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

import com.silicaproxy.console.client.AdminDtos.BlockedVerdict;
import com.silicaproxy.console.client.AdminDtos.CacheEntry;
import com.silicaproxy.console.client.AdminDtos.Outcome;
import com.silicaproxy.console.client.AdminDtos;
import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import com.silicaproxy.console.client.ProxyDtos.MatchedPolicy;
import com.silicaproxy.console.client.ProxyDtos.VulnerabilityHit;
import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.service.PackageDetailService.PackageDetail;
import org.jspecify.annotations.Nullable;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * What to do about a version the proxy did not let through : when a quarantine ends, which version fixes the
 * vulnerabilities, which rule or service blocks it, which versions already pass. Read from the same data as the
 * package page ; it does not replay the decision.
 *
 * <p>A version blocked in observation mode was downloaded all the same : the advice then starts with what to do about
 * that copy, and says what enforcement would do instead of what the client must do ({@code advice.observed.*} texts).
 */
public final class NextSteps {

    private static final int MAX_ALTERNATIVES = 4;
    private static final Formats FMT = new Formats();

    private NextSteps() {
    }

    /**
     * One piece of advice. {@code tone} : info, allow, retry, block, malware ; {@code versions} : versions to offer.
     */
    public record Advice(String tone, String text, @Nullable String link, @Nullable String linkLabel, List<String> versions) {
        public Advice {
            versions = List.copyOf(versions);
        }

        Advice(String tone, String text, @Nullable String link, @Nullable String linkLabel) {
            this(tone, text, link, linkLabel, List.of());
        }

        Advice(String tone, String text) {
            this(tone, text, null, null, List.of());
        }
    }

    static List<Advice> advise(PackageDetail d, ProxyRules rules, ProxyRules.@Nullable Threshold threshold, Instant now) {
        String version = d.version();
        VersionSeen last = d.selectedSeen();
        if (version == null || last == null || !last.blocking()) {
            return List.of();
        }
        boolean observed = last.outcome().observed();
        List<Advice> advice = new ArrayList<>();
        String source = String.valueOf(last.lastSource());
        if (observed) {
            Advice downloaded = downloaded(d, last, version);
            if ("malware".equals(downloaded.tone())) {
                return List.of(downloaded);
            }
            advice.add(downloaded);
        }
        if ("REGISTRY_QUARANTINE".equals(source)) {
            advice.add(quarantine(d.publishedAt(version), rules.quarantineMinAgeDays(d.ecosystem()), now, observed));
        } else if (source.startsWith("PUBLIC_VULN") || "OSV_LIVE".equals(source) || "DEPS_DEV".equals(source)) {
            advice.addAll(vulnerabilities(d, version, threshold, source, observed));
        } else if ("COMPANY_POLICY".equals(source)) {
            advice.add(policy(d, version, observed));
        } else if (source.startsWith("EXTERNAL_VALIDATION")) {
            advice.add(external(d, version, now, observed));
        } else {
            Advice other = other(source, observed);
            if (other != null) {
                advice.add(other);
            }
        }
        boolean malware = advice.stream().anyMatch(a -> "malware".equals(a.tone()));
        List<String> allowed = allowedVersions(d.versionsSeen(), version);
        if (!allowed.isEmpty() && !malware) {
            advice.add(new Advice("allow", I18n.t("advice.alternatives"), null, null, allowed));
        }
        return advice;
    }

    /** Text for a block that was applied, or its variant for one that was only observed. */
    private static String text(boolean observed, String code, Object... args) {
        return I18n.t((observed ? "advice.observed." : "advice.") + code, args);
    }

    /** First advice about a version downloaded in observation mode : an incident, a copy to purge, or nothing to undo. */
    private static Advice downloaded(PackageDetail d, VersionSeen last, String version) {
        Optional<String> advisory = hits(d, version).stream().filter(NextSteps::isMalware).map(VulnerabilityHit::id).findFirst()
                .or(() -> Optional.ofNullable(AdminDtos.malwareId(last.lastReason())));
        if (last.malware() || advisory.isPresent()) {
            return new Advice("malware", I18n.t("advice.observed.malware", advisory.map(id -> " (" + id + ")").orElse("")),
                    historyUrl(d), I18n.t("advice.link.whoRequested"));
        }
        boolean refusedSince = d.blockedVerdicts().stream().anyMatch(v -> v.version().equals(version));
        if (last.outcome() == Outcome.WOULD_RETRY && !refusedSince) {
            return new Advice("info", I18n.t("advice.observed.downloadedRetry"));
        }
        return new Advice("block", I18n.t("advice.observed.downloaded"), "/observation", I18n.t("nav.observation"));
    }

    private static List<VulnerabilityHit> hits(PackageDetail d, String version) {
        return d.search() == null ? List.of() : d.search().vulnerabilities().stream()
                .filter(v -> v.matchedVersions() == null || v.matchedVersions().isEmpty() || v.matchedVersions().contains(version))
                .toList();
    }

    private static String historyUrl(PackageDetail d) {
        return UriComponentsBuilder.fromPath("/decisions").queryParam("range", "30d").queryParam("eco", d.ecosystem())
                .queryParam("pkg", "=" + d.packageName()).encode().build().toUriString();
    }

    private static Advice quarantine(@Nullable Instant publishedAt, @Nullable Integer minAgeDays, Instant now, boolean observed) {
        if (minAgeDays == null || minAgeDays <= 0) {
            return new Advice("retry", text(observed, "quarantine.generic"), "/configuration", I18n.t("advice.link.configuration"));
        }
        if (publishedAt == null) {
            return new Advice("retry", text(observed, "quarantine.unknownDate", minAgeDays), "/configuration",
                    I18n.t("advice.link.configuration"));
        }
        Instant release = publishedAt.plus(Duration.ofDays(minAgeDays));
        if (release.isAfter(now)) {
            return new Advice("retry", text(observed, "quarantine.until", FMT.dateTime(release),
                    FMT.span(Duration.between(now, release)), minAgeDays));
        }
        return new Advice("allow", text(observed, "quarantine.over", FMT.dateTime(release)));
    }

    private static List<Advice> vulnerabilities(PackageDetail d, String version, ProxyRules.@Nullable Threshold threshold,
                                                String source, boolean observed) {
        List<VulnerabilityHit> hits = hits(d, version);
        List<VulnerabilityHit> malware = hits.stream().filter(NextSteps::isMalware).toList();
        if (!malware.isEmpty()) {
            return List.of(new Advice("malware", I18n.t("advice.malware", malware.getFirst().id()), historyUrl(d),
                    I18n.t("advice.link.whoRequested")));
        }
        List<VulnerabilityHit> blocking = threshold == null ? hits
                : hits.stream().filter(h -> threshold.blocks(h.cvssScore(), false)).toList();
        if (blocking.isEmpty()) {
            if ("OSV_LIVE".equals(source) || "DEPS_DEV".equals(source)) {
                return List.of(new Advice("block", text(observed, "live", new DecisionSourceCatalog().label(source))));
            }
            return List.of();
        }
        String fix = null;
        List<String> unfixed = new ArrayList<>();
        for (VulnerabilityHit hit : blocking) {
            String hitFix = fixedVersion(hit.affectedRanges(), version);
            if (hitFix == null) {
                unfixed.add(hit.id());
            } else if (fix == null || VersionOrder.INSTANCE.compare(hitFix, fix) > 0) {
                fix = hitFix;
            }
        }
        List<Advice> advice = new ArrayList<>();
        String ids = String.join(", ", blocking.stream().limit(3).map(VulnerabilityHit::id).toList()) + (blocking.size() > 3 ? "…" : "");
        if (fix != null && unfixed.isEmpty()) {
            String fixed = fix;
            boolean alreadyAllowed = d.versionsSeen().stream()
                    .anyMatch(s -> s.version().equals(fixed) && "ALLOW".equals(s.lastVerdict()));
            String text = I18n.t("advice.vulns.fix", fixed, ids) + (alreadyAllowed ? " " + I18n.t("advice.vulns.fixAllowed") : "");
            advice.add(new Advice("allow", text, packageUrl(d, fixed), I18n.t("advice.link.version", fixed)));
        } else {
            String ids2 = String.join(", ", unfixed.isEmpty() ? blocking.stream().map(VulnerabilityHit::id).toList() : unfixed);
            advice.add(new Advice("block", I18n.t("advice.vulns.noFix", ids2), exceptionUrl(d, version),
                    I18n.t("advice.link.exception")));
        }
        return advice;
    }

    private static Advice policy(PackageDetail d, String version, boolean observed) {
        Optional<MatchedPolicy> winner = d.evaluation() == null ? Optional.empty()
                : d.evaluation().rules().stream().filter(MatchedPolicy::wins).findFirst();
        String text = winner
                .map(r -> text(observed, "policy", r.packageName() + " @ " + r.versionPattern(),
                        r.reason() == null ? "" : " (" + r.reason() + ")"))
                .orElse(text(observed, "policy.unknown"));
        return new Advice("block", text, exceptionUrl(d, version), I18n.t("advice.link.exception"));
    }

    private static Advice external(PackageDetail d, String version, Instant now, boolean observed) {
        String link = UriComponentsBuilder.fromPath("/external-validation").queryParam("q", d.packageName()).encode().build()
                .toUriString();
        Optional<BlockedVerdict> blocked = d.blockedVerdicts().stream().filter(v -> v.version().equals(version)).findFirst();
        if (blocked.isPresent()) {
            BlockedVerdict v = blocked.get();
            return new Advice("block", I18n.t("advice.external.blocked", v.service(), v.reason() == null ? "" : " (" + v.reason() + ")"),
                    link, I18n.t("advice.link.verdicts"));
        }
        Optional<CacheEntry> pending = d.validations().stream()
                .filter(v -> v.version().equals(version) && "PENDING".equals(v.status()))
                .findFirst();
        if (pending.isPresent()) {
            CacheEntry e = pending.get();
            Duration age = e.age(now);
            return new Advice("retry", age == null
                    ? text(observed, "external.pending", e.service())
                    : text(observed, "external.pendingSince", e.service(), FMT.span(age)), link, I18n.t("advice.link.queue"));
        }
        return new Advice("retry", text(observed, "external.retry"), link, I18n.t("advice.link.queue"));
    }

    private static @Nullable Advice other(String source, boolean observed) {
        return switch (source) {
            case "UPSTREAM_THROTTLED" -> new Advice("retry", text(observed, "throttled"), "/system", I18n.t("advice.link.throttling"));
            case "REGISTRY_NOT_FOUND" -> new Advice("block", I18n.t("advice.notFound"));
            case "REGISTRY_ERROR", "API_FALLBACK_ERROR" -> new Advice("retry", text(observed, "registryError"), "/system",
                    I18n.t("advice.link.health"));
            case "REGISTRY_DEPRECATION" -> new Advice("block", I18n.t("advice.deprecated"));
            case "API_CACHE" -> new Advice("info", I18n.t("advice.cache"));
            default -> null;
        };
    }

    /** Versions the proxy let through recently, newest first, other than {@code version}. */
    static List<String> allowedVersions(List<VersionSeen> seen, String version) {
        return seen.stream()
                .filter(s -> "ALLOW".equals(s.lastVerdict()) && !s.version().equals(version))
                .map(VersionSeen::version)
                .sorted(VersionOrder.INSTANCE.reversed())
                .limit(MAX_ALTERNATIVES)
                .toList();
    }

    /**
     * The version that fixes the range containing {@code version}, or the smallest fix above it. Null when the
     * advisory names no fix.
     */
    static @Nullable String fixedVersion(@Nullable JsonNode ranges, String version) {
        if (ranges == null || !ranges.isArray()) {
            return null;
        }
        Comparator<String> order = VersionOrder.INSTANCE;
        String containing = null;
        String smallestAbove = null;
        for (JsonNode range : ranges) {
            String introduced = null;
            for (JsonNode event : range.path("events")) {
                if (event.has("introduced")) {
                    introduced = event.get("introduced").asString();
                } else if (event.has("fixed")) {
                    String fixed = event.get("fixed").asString();
                    boolean after = introduced == null || "0".equals(introduced) || order.compare(version, introduced) >= 0;
                    if (after && order.compare(version, fixed) < 0 && containing == null) {
                        containing = fixed;
                    }
                    if (order.compare(fixed, version) > 0 && (smallestAbove == null || order.compare(fixed, smallestAbove) < 0)) {
                        smallestAbove = fixed;
                    }
                    introduced = null;
                }
            }
        }
        return containing != null ? containing : smallestAbove;
    }

    private static boolean isMalware(VulnerabilityHit v) {
        return v.id().startsWith("MAL-") || "OPENSSF".equals(v.source());
    }

    private static String packageUrl(PackageDetail d, String version) {
        return UriComponentsBuilder.fromPath("/packages/view").queryParam("eco", d.ecosystem()).queryParam("name", d.packageName())
                .queryParam("version", version).encode().build().toUriString();
    }

    private static String exceptionUrl(PackageDetail d, String version) {
        return UriComponentsBuilder.fromPath("/policies").queryParam("simEco", d.ecosystem()).queryParam("simPkg", d.packageName())
                .queryParam("simVersion", version).fragment("simulator").encode().build().toUriString();
    }

    /**
     * Version order good enough to pick a fix : numeric parts compare as numbers, a pre-release
     * ({@code 1.0.0-beta}) comes before its release. Not a full SemVer / PEP 440 / Maven implementation.
     */
    enum VersionOrder implements Comparator<String> {
        INSTANCE;

        @Override
        public int compare(String a, String b) {
            String[] x = a.split("[.\\-+_]");
            String[] y = b.split("[.\\-+_]");
            int n = Math.max(x.length, y.length);
            for (int i = 0; i < n; i++) {
                if (i >= x.length) {
                    return isNumber(y[i]) ? -1 : 1;
                }
                if (i >= y.length) {
                    return isNumber(x[i]) ? 1 : -1;
                }
                int c = compareToken(x[i], y[i]);
                if (c != 0) {
                    return c;
                }
            }
            return 0;
        }

        private static int compareToken(String a, String b) {
            boolean na = isNumber(a);
            boolean nb = isNumber(b);
            if (na && nb) {
                return new java.math.BigInteger(a).compareTo(new java.math.BigInteger(b));
            }
            if (na != nb) {
                return na ? 1 : -1;
            }
            return a.compareToIgnoreCase(b);
        }

        private static boolean isNumber(String s) {
            return !s.isEmpty() && s.chars().allMatch(Character::isDigit);
        }
    }
}
