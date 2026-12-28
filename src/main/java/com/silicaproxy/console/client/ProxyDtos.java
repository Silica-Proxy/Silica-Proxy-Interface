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

import com.fasterxml.jackson.annotation.JsonAlias;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Mirrors of the JSON bodies returned by the SilicaProxy REST API.
 */
public final class ProxyDtos {

    private ProxyDtos() {
    }

    public record HealthReport(String status, @Nullable Map<String, ComponentHealth> components) {
        public Map<String, ComponentHealth> componentsOrEmpty() {
            return components == null ? Map.of() : components;
        }
    }

    public record ComponentHealth(String status, @Nullable Map<String, Object> details) {
        public Map<String, Object> detailsOrEmpty() {
            return details == null ? Map.of() : details;
        }
    }

    public record SyncStatusResponse(
            String overallStatus,
            @Nullable String nextSyncTime,
            @Nullable Map<String, JobStatus> jobs,
            @Nullable DataInventory dataInventory) {
        public Map<String, JobStatus> jobsOrEmpty() {
            return jobs == null ? Map.of() : jobs;
        }
    }

    public record JobStatus(
            String status,
            @Nullable Instant lastStartTime,
            @Nullable Instant lastEndTime,
            @Nullable Long durationMs,
            @Nullable String errorMessage,
            long itemsProcessed,
            @Nullable Instant nextRunTime,
            @Nullable Long itemsTotal,
            @Nullable Double progressPercent) {
    }

    public record DataInventory(
            long totalVulnerabilities,
            @Nullable Map<String, Long> vulnerabilitiesByEcosystem,
            long totalPolicies,
            @Nullable Map<String, Long> policiesByEcosystem) {
    }

    public record SearchResult(
            @Nullable List<CompanyPolicy> companyPolicies,
            @Nullable List<VulnerabilityHit> publicVulnerabilities,
            @Nullable List<ApiCacheHit> apiCacheEntries) {
        public List<CompanyPolicy> policies() {
            return companyPolicies == null ? List.of() : companyPolicies;
        }

        public List<VulnerabilityHit> vulnerabilities() {
            return publicVulnerabilities == null ? List.of() : publicVulnerabilities;
        }

        public List<ApiCacheHit> cacheEntries() {
            return apiCacheEntries == null ? List.of() : apiCacheEntries;
        }
    }

    public record CompanyPolicy(
            String packageName,
            String ecosystem,
            String versionPattern,
            String policyAction,
            @Nullable String reason,
            @Nullable String updatedBy,
            @Nullable Instant expiresAt) {
    }

    public record VulnerabilityHit(
            String id,
            String source,
            String packageName,
            String ecosystem,
            @Nullable String summary,
            @Nullable Double cvssScore,
            @Nullable Instant publishedAt,
            @Nullable List<String> matchedVersions,
            @Nullable JsonNode affectedRanges) {
    }

    public record ApiCacheHit(
            String packageName,
            String ecosystem,
            String version,
            @JsonAlias({"isSecure", "secure"}) boolean secure,
            @Nullable String apiSource,
            @Nullable Instant expiresAt,
            boolean expired) {
    }

    public record PolicyEvaluationResponse(String decision, @Nullable List<MatchedPolicy> matchingRules) {
        public List<MatchedPolicy> rules() {
            return matchingRules == null ? List.of() : matchingRules;
        }
    }

    public record MatchedPolicy(
            String packageName,
            String versionPattern,
            String policyAction,
            @Nullable String reason,
            int specificity,
            boolean wins) {
    }

    public record PolicySimulationRequest(
            String ecosystem,
            String packageName,
            String version,
            List<SimulationPolicyInput> policies) {
        public PolicySimulationRequest {
            policies = List.copyOf(policies);
        }
    }

    public record SimulationPolicyInput(
            String packageName,
            String versionPattern,
            String policyAction,
            @Nullable String reason) {
    }

    public record EvictionResult(int externalValidationCache, int externalValidationVerdicts, int apiCache) {
        public int total() {
            return externalValidationCache + externalValidationVerdicts + apiCache;
        }
    }

    /**
     * Webhook events put back in the queue of an API.
     */
    public record RetryResult(String endpoint, int requeued) {
    }

    public record MessageResponse(@Nullable String message) {
    }
}
