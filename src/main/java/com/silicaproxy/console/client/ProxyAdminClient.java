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

import com.silicaproxy.console.client.AdminDtos.ApiCacheBreakdown;
import com.silicaproxy.console.client.AdminDtos.ApiCacheEntry;
import com.silicaproxy.console.client.AdminDtos.AnomalyRow;
import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.AdminDtos.BlockedVerdict;
import com.silicaproxy.console.client.AdminDtos.CacheEntry;
import com.silicaproxy.console.client.AdminDtos.CacheStat;
import com.silicaproxy.console.client.AdminDtos.DangerousDownloads;
import com.silicaproxy.console.client.AdminDtos.CallSummary;
import com.silicaproxy.console.client.AdminDtos.DecisionPage;
import com.silicaproxy.console.client.AdminDtos.DeliveryDetail;
import com.silicaproxy.console.client.AdminDtos.DeliveryFilter;
import com.silicaproxy.console.client.AdminDtos.DeliveryPage;
import com.silicaproxy.console.client.AdminDtos.DeliverySummary;
import com.silicaproxy.console.client.AdminDtos.DistinctDecision;
import com.silicaproxy.console.client.AdminDtos.EffectiveConfig;
import com.silicaproxy.console.client.AdminDtos.FailedAdvisory;
import com.silicaproxy.console.client.AdminDtos.InventoryRow;
import com.silicaproxy.console.client.AdminDtos.JobRow;
import com.silicaproxy.console.client.AdminDtos.LockRow;
import com.silicaproxy.console.client.AdminDtos.PackageMetadata;
import com.silicaproxy.console.client.AdminDtos.PolicyRow;
import com.silicaproxy.console.client.AdminDtos.RunRow;
import com.silicaproxy.console.client.AdminDtos.ServiceCount;
import com.silicaproxy.console.client.AdminDtos.SeverityMapping;
import com.silicaproxy.console.client.AdminDtos.StatusCount;
import com.silicaproxy.console.client.AdminDtos.Summary;
import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import com.silicaproxy.console.client.AdminDtos.VulnDetail;
import com.silicaproxy.console.client.AdminDtos.VulnRow;
import com.silicaproxy.console.config.ProxyClientConfig;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriBuilder;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Typed access to the proxy's read-only admin API ({@code /api/admin/**}, READ key). This is the
 * console's only source of data : it never reads the proxy's database.
 */
@Component
public class ProxyAdminClient {

    private final RestClient client;

    public ProxyAdminClient(@Qualifier(ProxyClientConfig.READ_CLIENT) RestClient client) {
        this.client = client;
    }

    // ── Audit ───────────────────────────────────────────────────────────────────────────────

    /**
     * A page of decisions, newest first; {@code before} is the previous page's cursor.
     */
    public DecisionPage decisions(AuditFilter filter, @Nullable String before, int limit) {
        Map<String, @Nullable Object> params = filterParams(filter);
        params.put("before", before);
        params.put("limit", limit);
        return get("/api/admin/audit/decisions", params, new ParameterizedTypeReference<DecisionPage>() { });
    }

    /**
     * Decisions newer than {@code after} (live tail), newest first.
     */
    public List<AuditRow> decisionsAfter(AuditFilter filter, String after, int limit) {
        Map<String, @Nullable Object> params = filterParams(filter);
        params.put("after", after);
        params.put("limit", limit);
        return get("/api/admin/audit/decisions", params, new ParameterizedTypeReference<DecisionPage>() { }).rowsOrEmpty();
    }

    public Optional<AuditRow> decision(long id, Instant timestamp) {
        try {
            return Optional.of(get("/api/admin/audit/decisions/" + id, Map.of("timestamp", timestamp),
                    new ParameterizedTypeReference<AuditRow>() { }));
        } catch (ProxyApiException e) {
            if (e.status() == 404) {
                return Optional.empty();
            }
            throw e;
        }
    }

    public Summary summary(Instant from, Instant to, @Nullable String ecosystem, String bucket, int top) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("from", from);
        params.put("to", to);
        params.put("ecosystem", ecosystem);
        params.put("bucket", bucket);
        params.put("top", top);
        return get("/api/admin/audit/summary", params, new ParameterizedTypeReference<Summary>() { });
    }

    public List<VersionSeen> versionsSeen(String ecosystem, String packageName, Instant from, int limit) {
        return getList("/api/admin/audit/versions",
                Map.of("ecosystem", ecosystem, "packageName", packageName, "from", from, "limit", limit),
                new ParameterizedTypeReference<List<VersionSeen>>() { });
    }

    /**
     * Distinct versions requested in a window whose name matches one of the GitOps package patterns.
     */
    public List<DistinctDecision> distinctDecisions(Instant from, Instant to, String ecosystem, List<String> patterns, int limit) {
        if (patterns.isEmpty()) {
            return List.of();
        }
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("from", from);
        params.put("to", to);
        params.put("ecosystem", ecosystem);
        params.put("pattern", patterns);
        params.put("limit", limit);
        return getList("/api/admin/audit/distinct", params, new ParameterizedTypeReference<List<DistinctDecision>>() { });
    }

    // ── Policies, caches, jobs, packages, configuration ────────────────────────────────────

    public List<PolicyRow> policies(@Nullable String ecosystem, @Nullable String packageFilter, @Nullable String action) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("ecosystem", ecosystem);
        params.put("package", packageFilter);
        params.put("action", action);
        return getList("/api/admin/policies", params, new ParameterizedTypeReference<List<PolicyRow>>() { });
    }

    public List<CacheStat> cacheStats() {
        return getList("/api/admin/caches", Map.of(), new ParameterizedTypeReference<List<CacheStat>>() { });
    }

    public List<ApiCacheBreakdown> apiCacheBreakdown() {
        return getList("/api/admin/caches/api-cache/breakdown", Map.of(), new ParameterizedTypeReference<List<ApiCacheBreakdown>>() { });
    }

    public List<ApiCacheEntry> apiCacheEntries(@Nullable String ecosystem, String packageName, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("package", packageName);
        params.put("ecosystem", ecosystem);
        params.put("limit", limit);
        return getList("/api/admin/caches/api-cache/entries", params, new ParameterizedTypeReference<List<ApiCacheEntry>>() { });
    }

    public List<JobRow> jobs() {
        return getList("/api/admin/sync/jobs", Map.of(), new ParameterizedTypeReference<List<JobRow>>() { });
    }

    public Optional<JobRow> job(String jobId) {
        return jobs().stream().filter(j -> j.jobId().equals(jobId)).findFirst();
    }

    public List<RunRow> runs(@Nullable String jobId, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("job", jobId);
        params.put("limit", limit);
        return getList("/api/admin/sync/runs", params, new ParameterizedTypeReference<List<RunRow>>() { });
    }

    public List<LockRow> locks() {
        return getList("/api/admin/sync/locks", Map.of(), new ParameterizedTypeReference<List<LockRow>>() { });
    }

    public PackageMetadata packageMetadata(String ecosystem, String packageName) {
        return get("/api/admin/packages/metadata", Map.of("ecosystem", ecosystem, "packageName", packageName),
                new ParameterizedTypeReference<PackageMetadata>() { });
    }

    public EffectiveConfig config() {
        return get("/api/admin/config", Map.of(), new ParameterizedTypeReference<EffectiveConfig>() { });
    }

    // ── Vulnerabilities ─────────────────────────────────────────────────────────────────────

    public List<InventoryRow> vulnerabilityInventory() {
        return getList("/api/admin/vulnerabilities/inventory", Map.of(), new ParameterizedTypeReference<List<InventoryRow>>() { });
    }

    public List<VulnRow> searchVulnerabilities(String query, @Nullable String ecosystem, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("q", query);
        params.put("ecosystem", ecosystem);
        params.put("limit", limit);
        return getList("/api/admin/vulnerabilities/search", params, new ParameterizedTypeReference<List<VulnRow>>() { });
    }

    public List<VulnRow> recentMalware(@Nullable String ecosystem, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("ecosystem", ecosystem);
        params.put("limit", limit);
        return getList("/api/admin/vulnerabilities/malware", params, new ParameterizedTypeReference<List<VulnRow>>() { });
    }

    public List<VulnDetail> advisory(String id) {
        return getList("/api/admin/vulnerabilities/advisories/{id}", Map.of(), new ParameterizedTypeReference<List<VulnDetail>>() { },
                id);
    }

    public List<AnomalyRow> anomalies(@Nullable String ecosystem, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("ecosystem", ecosystem);
        params.put("limit", limit);
        return getList("/api/admin/vulnerabilities/anomalies", params, new ParameterizedTypeReference<List<AnomalyRow>>() { });
    }

    public List<FailedAdvisory> failedAdvisories(int limit) {
        return getList("/api/admin/vulnerabilities/failed-advisories", Map.of("limit", limit),
                new ParameterizedTypeReference<List<FailedAdvisory>>() { });
    }

    public List<SeverityMapping> severityMappings() {
        return getList("/api/admin/vulnerabilities/severity-mappings", Map.of(),
                new ParameterizedTypeReference<List<SeverityMapping>>() { });
    }

    // ── External validation ─────────────────────────────────────────────────────────────────

    public List<StatusCount> validationStatusCounts() {
        return getList("/api/admin/external-validation/status-counts", Map.of(), new ParameterizedTypeReference<List<StatusCount>>() { });
    }

    public List<ServiceCount> blockedVerdictCounts() {
        return getList("/api/admin/external-validation/blocked-counts", Map.of(), new ParameterizedTypeReference<List<ServiceCount>>() { });
    }

    /**
     * Exchanges with the external services since {@code from}, the same on every proxy instance.
     */
    public CallSummary validationCallSummary(Instant from) {
        return get("/api/admin/external-validation/summary", Map.of("from", from), new ParameterizedTypeReference<CallSummary>() { });
    }

    public List<CacheEntry> pendingValidations(int limit) {
        return getList("/api/admin/external-validation/pending", Map.of("limit", limit),
                new ParameterizedTypeReference<List<CacheEntry>>() { });
    }

    public List<CacheEntry> validationEntries(String ecosystem, String packageName) {
        return getList("/api/admin/external-validation/entries", Map.of("ecosystem", ecosystem, "packageName", packageName),
                new ParameterizedTypeReference<List<CacheEntry>>() { });
    }

    public List<BlockedVerdict> blockedVerdicts(@Nullable String ecosystem, @Nullable String packageFilter, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("ecosystem", ecosystem);
        params.put("package", packageFilter);
        params.put("limit", limit);
        return getList("/api/admin/external-validation/verdicts", params, new ParameterizedTypeReference<List<BlockedVerdict>>() { });
    }

    /**
     * History of the external validations of a package version, oldest first.
     */
    public List<AdminDtos.ValidationEvent> validationEvents(String ecosystem, String packageName, String version) {
        return getList("/api/admin/external-validation/events",
                Map.of("ecosystem", ecosystem, "packageName", packageName, "version", version),
                new ParameterizedTypeReference<List<AdminDtos.ValidationEvent>>() { });
    }

    /**
     * Rejected callbacks (unknown token, invalid key, already resolved, unsupported verdict), newest first.
     */
    public List<AdminDtos.ValidationEvent> rejectedCallbacks(int limit) {
        return getList("/api/admin/external-validation/rejected-callbacks", Map.of("limit", limit),
                new ParameterizedTypeReference<List<AdminDtos.ValidationEvent>>() { });
    }

    public List<BlockedVerdict> blockedVerdictsFor(String ecosystem, String packageName) {
        return getList("/api/admin/external-validation/verdicts", Map.of("ecosystem", ecosystem, "exactPackage", packageName),
                new ParameterizedTypeReference<List<BlockedVerdict>>() { });
    }

    // ── Webhook events, dangerous downloads ─────────────────────────────────────────────────

    /**
     * A page of webhook events, newest first; {@code before} is the previous page's cursor.
     */
    public DeliveryPage deliveries(DeliveryFilter filter, @Nullable String before, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("from", filter.from());
        params.put("to", filter.to());
        params.put("endpoint", filter.endpoint());
        params.put("status", filter.status());
        params.put("eventType", filter.eventType());
        params.put("before", before);
        params.put("limit", limit);
        return get("/api/admin/webhooks/deliveries", params, new ParameterizedTypeReference<DeliveryPage>() { });
    }

    /**
     * Webhook events received and given up by each API since {@code from}, the same on every proxy instance.
     */
    public DeliverySummary deliverySummary(Instant from) {
        return get("/api/admin/webhooks/summary", Map.of("from", from), new ParameterizedTypeReference<DeliverySummary>() { });
    }

    /**
     * One event with its payload, empty once the proxy purged it.
     */
    public Optional<DeliveryDetail> delivery(long id) {
        try {
            return Optional.of(get("/api/admin/webhooks/deliveries/" + id, Map.of(),
                    new ParameterizedTypeReference<DeliveryDetail>() { }));
        } catch (ProxyApiException e) {
            if (e.status() == 404) {
                return Optional.empty();
            }
            throw e;
        }
    }

    /**
     * Versions downloaded, then found dangerous; without {@code from}, over the window of the proxy's analysis.
     */
    public DangerousDownloads dangerousDownloads(@Nullable Instant from, @Nullable String ecosystem, boolean malwareOnly, int limit) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("from", from);
        params.put("ecosystem", ecosystem);
        params.put("malwareOnly", malwareOnly);
        params.put("limit", limit);
        return get("/api/admin/downloads/dangerous", params, new ParameterizedTypeReference<DangerousDownloads>() { });
    }

    // ── Plumbing ────────────────────────────────────────────────────────────────────────────

    private static Map<String, @Nullable Object> filterParams(AuditFilter filter) {
        Map<String, @Nullable Object> params = new LinkedHashMap<>();
        params.put("from", filter.from());
        params.put("to", filter.to());
        params.put("verdict", filter.verdict());
        params.put("source", filter.decisionSource());
        params.put("ecosystem", filter.ecosystem());
        params.put("package", filter.packageName());
        params.put("version", filter.version());
        params.put("client", filter.client());
        return params;
    }

    private <T> List<T> getList(String path, Map<String, ? extends @Nullable Object> params, ParameterizedTypeReference<List<T>> type,
                                Object... pathVariables) {
        return get(path, params, type, pathVariables);
    }

    private <T> T get(String path, Map<String, ? extends @Nullable Object> params, ParameterizedTypeReference<T> type,
                      Object... pathVariables) {
        return ProxyApiClient.call(() -> client.get().uri(b -> uri(b, path, params, pathVariables)).retrieve().body(type));
    }

    private static URI uri(UriBuilder builder, String path, Map<String, ? extends @Nullable Object> params, Object... pathVariables) {
        builder.path(path);
        params.forEach((name, value) -> {
            if (value instanceof List<?> values) {
                for (int i = 0; i < values.size(); i++) {
                    builder.queryParam(name, "{" + name + i + "}");
                }
            } else if (value != null && !(value instanceof String s && s.isBlank())) {
                builder.queryParam(name, "{" + name + "}");
            }
        });
        Map<String, Object> variables = new LinkedHashMap<>();
        params.forEach((name, value) -> {
            if (value instanceof List<?> values) {
                for (int i = 0; i < values.size(); i++) {
                    variables.put(name + i, String.valueOf(values.get(i)));
                }
            } else if (value != null) {
                variables.put(name, String.valueOf(value));
            }
        });
        if (pathVariables.length > 0) {
            // Only {id}-style path variables are used : bind them positionally after the query ones.
            variables.put("id", String.valueOf(pathVariables[0]));
        }
        return builder.build(variables);
    }
}
