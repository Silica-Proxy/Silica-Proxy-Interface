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

package com.silicaproxy.console.client;

import com.silicaproxy.console.config.I18n;
import org.jspecify.annotations.Nullable;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Mirrors of the JSON bodies of the proxy's read-only admin API ({@code /api/admin/**}).
 */
public final class AdminDtos {

    /**
     * Decision sources the proxy answers with a 429 (retry later) rather than a definitive verdict.
     */
    public static final List<String> RETRY_LATER = List.of(
            "EXTERNAL_VALIDATION_PENDING", "EXTERNAL_VALIDATION_UNAVAILABLE", "UPSTREAM_THROTTLED");

    private AdminDtos() {
    }

    // ── Audit ───────────────────────────────────────────────────────────────────────────────

    /**
     * One audited decision.
     */
    public record AuditRow(
            long id,
            Instant timestamp,
            String packageName,
            String packageVersion,
            String ecosystem,
            String decisionSource,
            String verdict,
            @Nullable String reason,
            int executionTimeMs,
            @Nullable String fullUrl,
            @Nullable String clientIp,
            @Nullable String userAgent,
            @Nullable String clientId,
            @Nullable String validationEvent,
            @Nullable String validationVerdict,
            @Nullable String validationService,
            @Nullable Instant validationAt) {

        public boolean retryLater() {
            return RETRY_LATER.contains(decisionSource);
        }

        /**
         * A 429 answered because of an external validation : its later result is worth showing.
         */
        public boolean awaitsValidation() {
            return "EXTERNAL_VALIDATION_PENDING".equals(decisionSource) || "EXTERNAL_VALIDATION_UNAVAILABLE".equals(decisionSource);
        }

        /**
         * Result that followed this decision : ALLOWED, BLOCKED, TIMEOUT, REFUSED, ERROR... or null when none yet.
         */
        public @Nullable String validationResult() {
            return validationEvent == null ? null : ValidationEvent.result(validationEvent, validationVerdict);
        }

        public String client() {
            if (clientId != null && !clientId.isBlank()) {
                return clientId;
            }
            return clientIp == null ? "" : clientIp;
        }
    }

    /**
     * Filters of the decision explorer, sent as query parameters. {@code verdict} : ALLOW, BLOCK or RETRY;
     * {@code packageName} : "contains", or exact when prefixed with {@code =}.
     */
    public record AuditFilter(
            Instant from,
            Instant to,
            @Nullable String verdict,
            @Nullable String decisionSource,
            @Nullable String ecosystem,
            @Nullable String packageName,
            @Nullable String version,
            @Nullable String client) {

        public static AuditFilter between(Instant from, Instant to) {
            return new AuditFilter(from, to, null, null, null, null, null, null);
        }
    }

    /**
     * One exchange with an external validation service.
     */
    public record ValidationEvent(Instant occurredAt, String service, String mode, String event, @Nullable String verdict,
                                  @Nullable String reason, @Nullable String requestUrl, @Nullable Integer httpStatus,
                                  @Nullable Long durationMs, @Nullable String responseExcerpt, @Nullable String callerIp) {

        /**
         * Outcome of an event : the verdict for a result event, else what happened.
         */
        public static String result(String event, @Nullable String verdict) {
            return switch (event) {
                case "TIMEOUT" -> "TIMEOUT";
                case "TRIGGER_ERROR" -> "REFUSED";
                case "TRIGGERED" -> "SENT";
                case "CALLBACK_REJECTED" -> "REJECTED";
                default -> verdict == null ? "UNKNOWN" : verdict;
            };
        }

        public String result() {
            return result(event, verdict);
        }

        public String label() {
            return switch (event) {
                case "TRIGGERED", "TRIGGER_ERROR", "ACK_VERDICT", "CALLBACK", "CALLBACK_REJECTED", "SYNC_RESULT", "TIMEOUT" ->
                        I18n.t("validationEvent." + event);
                default -> event;
            };
        }
    }

    /**
     * A page of decisions; {@code nextCursor} is null on the last page.
     */
    public record DecisionPage(@Nullable List<AuditRow> rows, @Nullable String nextCursor) {
        public List<AuditRow> rowsOrEmpty() {
            return rows == null ? List.of() : rows;
        }
    }

    /**
     * Number of decisions by kind over a window.
     */
    public record Totals(long total, long allowed, long blocked, long retryLater, double avgMs, double p95Ms) {

        public double blockedPercent() {
            return total == 0 ? 0 : 100.0 * blocked / total;
        }
    }

    /**
     * Decisions of one time bucket.
     */
    public record Bucket(Instant start, long allowed, long blocked, long retryLater) {
    }

    /**
     * A label and its number of occurrences.
     */
    public record Count(String key, @Nullable String detail, long count) {
    }

    /**
     * Aggregates of the audit log over a window.
     */
    public record Summary(Instant from, Instant to, Totals totals, @Nullable List<Bucket> series,
                          @Nullable List<Count> blocksBySource, @Nullable List<Count> topPackages,
                          @Nullable List<Count> topClients) {
    }

    /**
     * A version of a package seen by the proxy, with its latest decision.
     */
    public record VersionSeen(String version, long hits, Instant lastSeen, String lastVerdict, String lastSource,
                              @Nullable String lastReason) {

        public boolean retryLater() {
            return RETRY_LATER.contains(lastSource);
        }
    }

    /**
     * A distinct package version seen in a window, used to replay simulated policies.
     */
    public record DistinctDecision(String packageName, String version, String lastVerdict, String lastSource, long hits,
                                   @Nullable List<String> clients) {

        public List<String> clientsOrEmpty() {
            return clients == null ? List.of() : clients;
        }
    }

    // ── Policies ────────────────────────────────────────────────────────────────────────────

    /**
     * One company policy rule ({@code versionPattern} in GitOps notation).
     */
    public record PolicyRow(String packageName, String ecosystem, String versionPattern, String action,
                            @Nullable String reason, @Nullable String updatedBy, @Nullable Instant updatedAt,
                            @Nullable Instant expiresAt) {

        private static final Duration EXPIRING_SOON = Duration.ofDays(7);

        public String status(Instant now) {
            if (expiresAt == null) {
                return "PERMANENT";
            }
            if (!expiresAt.isAfter(now)) {
                return "EXPIRED";
            }
            return expiresAt.isBefore(now.plus(EXPIRING_SOON)) ? "EXPIRING" : "ACTIVE";
        }

        public boolean blocking() {
            return !"ALLOW".equalsIgnoreCase(action);
        }
    }

    // ── Vulnerabilities ─────────────────────────────────────────────────────────────────────

    /**
     * Number of records for one source and ecosystem.
     */
    public record InventoryRow(String source, String ecosystem, long total, long malware) {
    }

    /**
     * A vulnerability record for one package.
     */
    public record VulnRow(String id, String source, String ecosystem, String packageName, @Nullable String summary,
                          @Nullable Double score, boolean inheritedScore, @Nullable Instant publishedAt,
                          @Nullable Instant importedAt) {

        public boolean malware() {
            return id.startsWith("MAL-") || "OPENSSF".equals(source);
        }
    }

    /**
     * Full advisory record for one affected package.
     */
    public record VulnDetail(VulnRow row, @Nullable String details, @Nullable String affectedVersions,
                             @Nullable String affectedRanges, @Nullable String relatedIds) {
    }

    /**
     * Version string the ingestion flagged as suspicious.
     */
    public record AnomalyRow(String vulnerabilityId, String source, String packageName, String ecosystem,
                             String suspiciousVersion, @Nullable Instant detectedAt, @Nullable Double cvssScore) {
    }

    /**
     * OSV advisory the incremental sync could not ingest.
     */
    public record FailedAdvisory(String ecosystem, String advisoryId, @Nullable Instant firstFailedAt,
                                 @Nullable Instant lastFailedAt, int attempts, @Nullable String lastError) {
    }

    /**
     * CVSS range of a severity level.
     */
    public record SeverityMapping(String level, BigDecimal minCvss, BigDecimal maxCvss) {
    }

    // ── External validation ─────────────────────────────────────────────────────────────────

    /**
     * Number of cached results for one service, mode and status.
     */
    public record StatusCount(String service, String mode, String status, long count) {
    }

    /**
     * Number of permanent BLOCKED verdicts of a service.
     */
    public record ServiceCount(String service, long count) {
    }

    /**
     * A cached validation result.
     */
    public record CacheEntry(String service, String ecosystem, String packageName, String version, String mode, String status,
                             @Nullable String reason, @Nullable Instant createdAt, @Nullable Instant updatedAt,
                             @Nullable Instant expiresAt) {

        public @Nullable Duration age(Instant now) {
            return createdAt == null ? null : Duration.between(createdAt, now);
        }
    }

    /**
     * A permanent BLOCKED verdict.
     */
    public record BlockedVerdict(String service, String ecosystem, String packageName, String version,
                                 @Nullable String reason, @Nullable Instant createdAt) {
    }

    // ── Caches, jobs, packages, configuration ──────────────────────────────────────────────

    /**
     * Entries of one cache; {@code expired} is null for a table without expiry.
     */
    public record CacheStat(String table, String label, String description, long total, @Nullable Long expired) {
    }

    /**
     * Breakdown of the API cache by source and verdict.
     */
    public record ApiCacheBreakdown(String source, long secure, long insecure, long expired) {
    }

    /**
     * An API cache entry.
     */
    public record ApiCacheEntry(String ecosystem, String packageName, String version, boolean secure,
                                @Nullable String source, @Nullable Instant expiresAt) {
    }

    /**
     * Current state of a synchronization job.
     */
    public record JobRow(String jobId, String status, @Nullable Instant lastStartTime, @Nullable Instant lastEndTime,
                         @Nullable Long durationMs, @Nullable String errorMessage, long itemsProcessed,
                         @Nullable Long itemsTotal, @Nullable Instant nextRunTime, @Nullable String lockName,
                         boolean lockHeld) {

        /**
         * A RUNNING row only means running while its lock is held; otherwise the proxy died mid-run.
         */
        public String effectiveStatus() {
            return "RUNNING".equals(status) && lockName != null && !lockHeld ? "ORPHANED" : status;
        }
    }

    /**
     * One past run of a job.
     */
    public record RunRow(long id, String jobId, String syncType, @Nullable String ecosystem, @Nullable String sourceUrl,
                         Instant startedAt, @Nullable Instant endedAt, @Nullable Long durationMs, String status,
                         long discovered, long created, long updated, long skipped, long failed,
                         @Nullable String watermarkFrom, @Nullable String watermarkTo, @Nullable String errorMessage) {
    }

    /**
     * A ShedLock lock.
     */
    public record LockRow(String name, @Nullable Instant lockUntil, @Nullable Instant lockedAt, @Nullable String lockedBy,
                          boolean held) {
    }

    /**
     * Publication date of a version.
     */
    public record PublishedVersion(String version, Instant publishedAt) {
    }

    /**
     * npm deprecation flag of a version.
     */
    public record Deprecation(String version, @Nullable String reason) {
    }

    /**
     * Registry metadata kept for a package.
     */
    public record PackageMetadata(@Nullable List<PublishedVersion> published, @Nullable List<Deprecation> deprecations) {
        public List<PublishedVersion> publishedOrEmpty() {
            return published == null ? List.of() : published;
        }

        public List<Deprecation> deprecationsOrEmpty() {
            return deprecations == null ? List.of() : deprecations;
        }
    }

    /**
     * Effective {@code silicaproxy.*} configuration, secrets masked by the proxy.
     */
    public record EffectiveConfig(@Nullable Map<String, String> properties) {
        public Map<String, String> propertiesOrEmpty() {
            return properties == null ? Map.of() : properties;
        }
    }
}
