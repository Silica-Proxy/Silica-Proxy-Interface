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

import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyDtos.ComponentHealth;
import com.silicaproxy.console.client.ProxyDtos.HealthReport;
import com.silicaproxy.console.client.AdminDtos.DeliveryCounts;
import com.silicaproxy.console.client.AdminDtos.JobRow;
import com.silicaproxy.console.client.ProxyAdminClient;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalDouble;

/**
 * Global health shown in the top bar of every page and as alerts on the dashboard. Cached for a few
 * seconds : every page render needs it.
 */
@Service
public class StatusService {

    private static final Duration CACHE_TTL = Duration.ofSeconds(15);
    private static final long CA_WARNING_DAYS = 30;
    private static final String GITOPS_JOB = "gitops-sync";

    private final ProxyApiClient api;
    private final ProxyAdminClient admin;
    private final PrometheusScraper prometheus;
    private final Clock clock;

    private volatile @Nullable SystemStatus cached;
    private volatile @Nullable Instant unreachableSince;

    public StatusService(ProxyApiClient api, ProxyAdminClient admin, PrometheusScraper prometheus) {
        this.api = api;
        this.admin = admin;
        this.prometheus = prometheus;
        this.clock = Clock.systemUTC();
    }

    /**
     * Whether the proxy applies its blocks. UNKNOWN : unreachable, or a version without observation mode.
     */
    public enum EnforcementMode {
        ENFORCE, OBSERVE, UNKNOWN;

        static EnforcementMode parse(@Nullable String value) {
            return switch (value == null ? "" : value.strip().toUpperCase(Locale.ROOT)) {
                case "ENFORCE" -> ENFORCE;
                case "OBSERVE" -> OBSERVE;
                default -> UNKNOWN;
            };
        }
    }

    /**
     * Summary of the proxy's state.
     *
     * @param health          proxy health report, null when the API could not be reached
     * @param healthError     why the API could not be reached
     * @param lastVulnSync    end of the latest successful vulnerability sync (any source)
     * @param lastGitOpsSync  end of the latest successful GitOps sync
     * @param caDaysRemaining days before the MITM CA expires, null when unknown
     * @param suspendedHosts  upstream hosts currently suspended because they throttle, null when unknown
     * @param unreachableSince first failed health check of the current outage, null when the API answers
     * @param enforcement     whether the blocks are applied or only observed
     */
    public record SystemStatus(
            String status,
            @Nullable HealthReport health,
            @Nullable String healthError,
            @Nullable Instant lastVulnSync,
            @Nullable Instant lastGitOpsSync,
            @Nullable Long caDaysRemaining,
            @Nullable Integer suspendedHosts,
            List<Alert> alerts,
            Instant computedAt,
            @Nullable Instant unreachableSince,
            EnforcementMode enforcement) {

        public SystemStatus {
            alerts = List.copyOf(alerts);
        }

        /** The proxy only records its blocks : it does not protect. */
        public boolean observing() {
            return enforcement == EnforcementMode.OBSERVE;
        }

        public String tone() {
            return switch (status) {
                case "UP" -> "allow";
                case "DEGRADED" -> "retry";
                default -> "block";
            };
        }
    }

    public SystemStatus current() {
        SystemStatus status = cached;
        if (status != null && status.computedAt().plus(CACHE_TTL).isAfter(clock.instant())) {
            return status;
        }
        status = compute();
        cached = status;
        return status;
    }

    /**
     * Forgets the cached status and the metrics behind it, e.g. after an action that changes it.
     */
    public void invalidate() {
        prometheus.invalidate();
        cached = null;
    }

    @SuppressWarnings("PMD.CognitiveComplexity")
    private SystemStatus compute() {
        Instant now = clock.instant();
        List<Alert> alerts = new ArrayList<>();

        HealthReport health = null;
        String healthError = null;
        try {
            health = api.health();
        } catch (ProxyApiException e) {
            healthError = e.getMessage();
            alerts.add(Alert.danger("/system", "alert.proxyUnreachable", String.valueOf(e.getMessage())));
        }
        if (health != null) {
            for (Map.Entry<String, ComponentHealth> component : health.componentsOrEmpty().entrySet()) {
                if (!"UP".equals(component.getValue().status())) {
                    Object message = component.getValue().detailsOrEmpty().get("message");
                    String level = "DOWN".equals(component.getValue().status()) ? "danger" : "warning";
                    alerts.add(message == null
                            ? new Alert(level, "alert.component", List.of(component.getKey(), component.getValue().status()), "/system")
                            : new Alert(level, "alert.component.message",
                                    List.of(component.getKey(), component.getValue().status(), message.toString()), "/system"));
                }
            }
        }

        List<JobRow> jobs = safeJobs();
        Instant lastVuln = jobs.stream()
                .filter(j -> !GITOPS_JOB.equals(j.jobId()) && "SUCCESS".equals(j.status()))
                .map(JobRow::lastEndTime).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
        Instant lastGitOps = jobs.stream()
                .filter(j -> GITOPS_JOB.equals(j.jobId()) && "SUCCESS".equals(j.status()))
                .map(JobRow::lastEndTime).filter(Objects::nonNull).findFirst().orElse(null);
        for (JobRow job : jobs) {
            String effective = job.effectiveStatus();
            if ("FAILED".equals(effective)) {
                alerts.add(job.errorMessage() == null
                        ? Alert.warning("/jobs", "alert.jobFailed", job.jobId())
                        : Alert.warning("/jobs", "alert.jobFailed.message", job.jobId(), truncate(job.errorMessage())));
            } else if ("ORPHANED".equals(effective)) {
                alerts.add(Alert.warning("/jobs", "alert.jobOrphaned", job.jobId()));
            }
        }
        int failedAdvisories = safeFailedAdvisories();
        if (failedAdvisories > 0) {
            alerts.add(Alert.warning("/vulnerabilities#failed", "alert.failedAdvisories", failedAdvisories));
        }

        PrometheusScraper.Snapshot metrics = prometheus.current();
        Long caDays = caDaysRemaining(health, metrics);
        if (caDays != null && caDays < CA_WARNING_DAYS) {
            alerts.add(new Alert(caDays < 7 ? "danger" : "warning", "alert.caExpiring", List.of(caDays), "/system"));
        }
        Integer suspended = null;
        OptionalDouble suspendedValue = metrics.value("silicaproxy_upstream_suspended_hosts");
        if (suspendedValue.isPresent()) {
            suspended = (int) suspendedValue.getAsDouble();
            if (suspended > 0) {
                alerts.add(Alert.warning("/system", "alert.suspendedHosts", suspended));
            }
        }

        alerts.addAll(WebhookAlerts.from(metrics, health == null ? null : safeDeliveryCounts()));

        String status = health == null ? "UNREACHABLE" : health.status();
        Instant since = unreachableSince;
        if (health == null && since == null) {
            since = now;
        } else if (health != null) {
            since = null;
        }
        unreachableSince = since;
        return new SystemStatus(status, health, healthError, lastVuln, lastGitOps, caDays, suspended, alerts, now, since,
                enforcementMode(health, metrics));
    }

    /**
     * Read from the gauge of the scrape already done ; the configuration is only asked for when the gauge is missing.
     */
    private EnforcementMode enforcementMode(@Nullable HealthReport health, PrometheusScraper.Snapshot metrics) {
        OptionalDouble observing = metrics.value("silicaproxy_enforcement_observing");
        if (observing.isPresent()) {
            return observing.getAsDouble() > 0 ? EnforcementMode.OBSERVE : EnforcementMode.ENFORCE;
        }
        if (health == null) {
            return EnforcementMode.UNKNOWN;
        }
        try {
            return EnforcementMode.parse(admin.config().propertiesOrEmpty().get("enforcement.mode"));
        } catch (ProxyApiException e) {
            return EnforcementMode.UNKNOWN;
        }
    }

    private List<JobRow> safeJobs() {
        try {
            return admin.jobs();
        } catch (ProxyApiException e) {
            return List.of();
        }
    }

    /** Null when unknown : a proxy that does not answer, or too old to count them. */
    private @Nullable List<DeliveryCounts> safeDeliveryCounts() {
        try {
            return admin.deliverySummary(WebhookStatusService.PERIOD.from(clock.instant())).rowsOrEmpty();
        } catch (ProxyApiException e) {
            return null;
        }
    }

    private int safeFailedAdvisories() {
        try {
            return admin.failedAdvisories(1000).size();
        } catch (ProxyApiException e) {
            return 0;
        }
    }

    private static @Nullable Long caDaysRemaining(@Nullable HealthReport health, PrometheusScraper.Snapshot metrics) {
        if (health != null) {
            ComponentHealth ca = health.componentsOrEmpty().get("caCertificate");
            if (ca != null && ca.detailsOrEmpty().get("daysRemaining") instanceof Number days) {
                return days.longValue();
            }
        }
        OptionalDouble seconds = metrics.value("silicaproxy_ssl_mitm_ca_seconds_until_expiry");
        return seconds.isPresent() ? (long) (seconds.getAsDouble() / 86_400) : null;
    }

    private static String truncate(String text) {
        return text.length() > 140 ? text.substring(0, 140) + "…" : text;
    }
}
