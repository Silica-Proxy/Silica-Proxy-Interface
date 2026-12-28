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

import com.silicaproxy.console.client.AdminDtos.DistinctDecision;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyDtos.PolicyEvaluationResponse;
import com.silicaproxy.console.client.ProxyDtos.SimulationPolicyInput;
import com.silicaproxy.console.config.ConsoleProperties;
import com.silicaproxy.console.service.PolicyImpactService.Change;
import com.silicaproxy.console.service.PolicyImpactService.ImpactReport;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * What a simulated rule changes, for every state a version can come from.
 */
class PolicyImpactServiceTest {

    private static final List<DistinctDecision> SEEN = List.of(
            seen("allowed", "ALLOW", "API_CACHE"),
            seen("blocked", "BLOCK", "REGISTRY_QUARANTINE"),
            seen("retry", "BLOCK", "EXTERNAL_VALIDATION_PENDING"),
            seen("would-block", "WOULD_BLOCK", "REGISTRY_QUARANTINE"),
            seen("would-block-policy", "WOULD_BLOCK", "COMPANY_POLICY"),
            seen("would-retry", "WOULD_BLOCK", "EXTERNAL_VALIDATION_PENDING"));

    private final ProxyApiClient api = mock();
    private final ProxyAdminClient admin = mock();
    private final ConsoleProperties properties = mock();

    @Test
    void anAllowRuleLiftsAWouldBlockWithoutCallingItNewlyAllowed() {
        ImpactReport report = replay("ALLOWED");

        assertThat(report.newlyAllowed()).extracting(Change::packageName).containsExactly("blocked");
        assertThat(report.noLongerWouldBlock()).extracting(Change::packageName).containsExactly("would-block");
        assertThat(report.noLongerWouldBlock().getFirst().before()).isEqualTo("WOULD_BLOCK");
        assertThat(report.noLongerWouldBlockRequests()).isEqualTo(3);
        assertThat(report.newlyBlocked()).isEmpty();
        assertThat(report.unchanged()).isEqualTo(4);
        assertThat(report.observed()).isEqualTo(3);
    }

    @Test
    void aBlockRuleChangesWhatWentThroughAndNotWhatWouldAlreadyBeRefused() {
        ImpactReport report = replay("BLOCKED");

        assertThat(report.newlyBlocked()).extracting(Change::packageName).containsExactly("allowed", "would-retry");
        assertThat(report.newlyAllowed()).isEmpty();
        assertThat(report.noLongerWouldBlock()).isEmpty();
        assertThat(report.unchanged()).isEqualTo(4);
    }

    private ImpactReport replay(String decision) {
        when(properties.audit()).thenReturn(new ConsoleProperties.Audit(31, 500));
        when(admin.distinctDecisions(any(), any(), any(), any(), anyInt())).thenReturn(SEEN);
        PolicyEvaluationResponse response = mock();
        when(response.decision()).thenReturn(decision);
        when(response.rules()).thenReturn(List.of());
        when(api.simulatePolicy(any())).thenReturn(response);
        SimulationPolicyInput rule = mock();
        when(rule.packageName()).thenReturn("*");
        return new PolicyImpactService(api, admin, properties).impact("npm", List.of(rule), TimeRange.D7);
    }

    private static DistinctDecision seen(String name, String verdict, String source) {
        return new DistinctDecision(name, "1.0", verdict, source, 3, List.of("ci"));
    }
}
