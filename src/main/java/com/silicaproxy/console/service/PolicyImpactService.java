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
import com.silicaproxy.console.client.ProxyDtos.MatchedPolicy;
import com.silicaproxy.console.client.ProxyDtos.PolicyEvaluationResponse;
import com.silicaproxy.console.client.ProxyDtos.PolicySimulationRequest;
import com.silicaproxy.console.client.ProxyDtos.SimulationPolicyInput;
import com.silicaproxy.console.config.ConsoleProperties;
import com.silicaproxy.console.client.AdminDtos;
import com.silicaproxy.console.client.AdminDtos.DistinctDecision;
import com.silicaproxy.console.client.ProxyAdminClient;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;

/**
 * Replays a set of simulated rules on the package versions recently requested through the proxy, to
 * show which decisions they would change. Matching is delegated to the proxy's simulation endpoint so
 * the console never re-implements the rule semantics.
 */
@Service
public class PolicyImpactService {

    private static final int CONCURRENCY = 8;

    private final ProxyApiClient api;
    private final ProxyAdminClient admin;
    private final int maxPackages;

    public PolicyImpactService(ProxyApiClient api, ProxyAdminClient admin, ConsoleProperties properties) {
        this.api = api;
        this.admin = admin;
        this.maxPackages = Math.max(1, properties.audit().impactMaxPackages());
    }

    /**
     * A package version whose decision would change.
     */
    public record Change(String packageName, String version, String before, String after, long hits, List<String> clients,
                         @Nullable String rule) {

        public Change {
            clients = List.copyOf(clients);
        }
    }

    /**
     * Matches of one simulated rule.
     */
    public record RuleImpact(SimulationPolicyInput rule, long versions, long requests) {
    }

    /**
     * Result of a replay.
     */
    public record ImpactReport(
            TimeRange range,
            int candidates,
            boolean truncated,
            List<Change> newlyBlocked,
            List<Change> newlyAllowed,
            int unchanged,
            List<RuleImpact> perRule,
            List<String> errors) {

        public ImpactReport {
            newlyBlocked = List.copyOf(newlyBlocked);
            newlyAllowed = List.copyOf(newlyAllowed);
            perRule = List.copyOf(perRule);
            errors = List.copyOf(errors);
        }

        public long blockedRequests() {
            return newlyBlocked.stream().mapToLong(Change::hits).sum();
        }

        public long allowedRequests() {
            return newlyAllowed.stream().mapToLong(Change::hits).sum();
        }
    }

    public PolicyEvaluationResponse simulateOne(String ecosystem, String packageName, String version,
                                                List<SimulationPolicyInput> rules) {
        return api.simulatePolicy(new PolicySimulationRequest(ecosystem, packageName, version, rules));
    }

    @SuppressWarnings("PMD.CognitiveComplexity")
    public ImpactReport impact(String ecosystem, List<SimulationPolicyInput> rules, TimeRange range) {
        Instant to = Instant.now();
        List<String> patterns = rules.stream().map(SimulationPolicyInput::packageName).distinct().toList();
        List<DistinctDecision> candidates = admin.distinctDecisions(range.from(to), to, ecosystem, patterns, maxPackages + 1);
        boolean truncated = candidates.size() > maxPackages;
        if (truncated) {
            candidates = candidates.subList(0, maxPackages);
        }

        List<@Nullable PolicyEvaluationResponse> results = evaluateAll(ecosystem, rules, candidates);
        List<Change> blocked = new ArrayList<>();
        List<Change> allowed = new ArrayList<>();
        LinkedHashSet<String> errors = new LinkedHashSet<>();
        long[] ruleVersions = new long[rules.size()];
        long[] ruleRequests = new long[rules.size()];
        int unchanged = 0;
        for (int i = 0; i < candidates.size(); i++) {
            DistinctDecision candidate = candidates.get(i);
            PolicyEvaluationResponse result = results.get(i);
            if (result == null) {
                errors.add(I18n.t("simulation.error.candidate", candidate.packageName() + "@" + candidate.version()));
                continue;
            }
            MatchedPolicy winner = result.rules().stream().filter(MatchedPolicy::wins).findFirst().orElse(null);
            int ruleIndex = winner == null ? -1 : indexOf(rules, winner);
            if (ruleIndex >= 0) {
                ruleVersions[ruleIndex]++;
                ruleRequests[ruleIndex] += candidate.hits();
            }
            String ruleLabel = winner == null ? null : winner.packageName() + " @ " + winner.versionPattern();
            boolean wasAllowed = "ALLOW".equals(candidate.lastVerdict());
            boolean wasBlocked = "BLOCK".equals(candidate.lastVerdict()) && !AdminDtos.RETRY_LATER.contains(candidate.lastSource());
            if ("BLOCKED".equals(result.decision()) && wasAllowed) {
                blocked.add(change(candidate, "ALLOW", "BLOCK", ruleLabel));
            } else if ("ALLOWED".equals(result.decision()) && wasBlocked && !"COMPANY_POLICY".equals(candidate.lastSource())) {
                allowed.add(change(candidate, "BLOCK", "ALLOW", ruleLabel));
            } else {
                unchanged++;
            }
        }
        List<RuleImpact> perRule = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            perRule.add(new RuleImpact(rules.get(i), ruleVersions[i], ruleRequests[i]));
        }
        return new ImpactReport(range, candidates.size(), truncated, blocked, allowed, unchanged, perRule, List.copyOf(errors));
    }

    private List<@Nullable PolicyEvaluationResponse> evaluateAll(String ecosystem, List<SimulationPolicyInput> rules,
                                                                 List<DistinctDecision> candidates) {
        Semaphore permits = new Semaphore(CONCURRENCY);
        List<@Nullable PolicyEvaluationResponse> results = new ArrayList<>();
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<PolicyEvaluationResponse>> futures = new ArrayList<>();
            for (DistinctDecision candidate : candidates) {
                futures.add(executor.submit(() -> {
                    permits.acquire();
                    try {
                        return simulateOne(ecosystem, candidate.packageName(), candidate.version(), rules);
                    } finally {
                        permits.release();
                    }
                }));
            }
            for (Future<PolicyEvaluationResponse> future : futures) {
                results.add(await(future));
            }
        }
        return results;
    }

    private static @Nullable PolicyEvaluationResponse await(Future<PolicyEvaluationResponse> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException e) {
            if (e.getCause() instanceof ProxyApiException) {
                return null;
            }
            throw new IllegalStateException(e.getCause());
        }
    }

    private static Change change(DistinctDecision candidate, String before, String after, @Nullable String rule) {
        return new Change(candidate.packageName(), candidate.version(), before, after, candidate.hits(), candidate.clientsOrEmpty(), rule);
    }

    private static int indexOf(List<SimulationPolicyInput> rules, MatchedPolicy winner) {
        for (int i = 0; i < rules.size(); i++) {
            SimulationPolicyInput rule = rules.get(i);
            if (rule.packageName().equals(winner.packageName()) && rule.versionPattern().equals(winner.versionPattern())) {
                return i;
            }
        }
        return -1;
    }
}
