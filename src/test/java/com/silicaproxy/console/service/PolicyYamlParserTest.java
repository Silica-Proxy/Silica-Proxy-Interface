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

import com.silicaproxy.console.client.ProxyDtos.SimulationPolicyInput;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PolicyYamlParserTest {

    @Test
    void readsGitOpsRules() {
        List<SimulationPolicyInput> rules = PolicyYamlParser.parse("""
                rules:
                  - package: "@acme/*"
                    version: "*"
                    action: block
                    reason: confusion
                  - package: lodash
                    version: "4.17.21"
                    action: ALLOW
                    reason: vetted
                    expires: "2999-12-31"
                """);
        assertThat(rules).containsExactly(
                new SimulationPolicyInput("@acme/*", "*", "BLOCK", "confusion"),
                new SimulationPolicyInput("lodash", "4.17.21", "ALLOW", "vetted"));
    }

    @Test
    void acceptsABareList() {
        assertThat(PolicyYamlParser.parse("- package: x\n  version: '*'\n  action: block\n  reason: r\n")).hasSize(1);
    }

    @Test
    void rejectsInvalidRules() {
        assertThatThrownBy(() -> PolicyYamlParser.parse("")).hasMessageContaining("No rules");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules: [")).hasMessageContaining("Invalid YAML");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - action: block\n")).hasMessageContaining("package");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - package: x\n    version: '*'\n    action: deny\n"))
                .hasMessageContaining("allow or block");
        assertThatThrownBy(() -> PolicyYamlParser.parse("foo: bar")).hasMessageContaining("rules");
    }

    @Test
    void rejectsWhatTheGitOpsSyncWouldSkip() {
        // GitOpsSyncService.toCompanyPolicy drops a rule without version or reason, an expired one, and an ALLOW
        // rule whose end date cannot be read.
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - package: x\n    action: block\n    reason: r\n"))
                .hasMessageContaining("“version” is required");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - package: x\n    version: '*'\n    action: block\n"))
                .hasMessageContaining("“reason” is required");
        assertThatThrownBy(() -> PolicyYamlParser.parse(
                "rules:\n  - package: x\n    version: '*'\n    action: allow\n    reason: r\n    expires: '2020-01-01'\n"))
                .hasMessageContaining("already expired");
        assertThatThrownBy(() -> PolicyYamlParser.parse(
                "rules:\n  - package: x\n    version: '*'\n    action: allow\n    reason: r\n    expires: soon\n"))
                .hasMessageContaining("unreadable “expires”");
        // An unreadable end date on a BLOCK rule is kept by the proxy, without end date.
        assertThat(PolicyYamlParser.parse(
                "rules:\n  - package: x\n    version: '*'\n    action: block\n    reason: r\n    expires: soon\n")).hasSize(1);
    }

    @Test
    void readsTheEndDateLikeTheProxy() {
        assertThat(PolicyYamlParser.parseExpiry("2026-12-31")).isEqualTo(java.time.Instant.parse("2027-01-01T00:00:00Z"));
        assertThat(PolicyYamlParser.parseExpiry("2026-12-31T18:00:00+01:00")).isEqualTo(java.time.Instant.parse("2026-12-31T17:00:00Z"));
        assertThat(PolicyYamlParser.parseExpiry("2026-12-31T18:00:00")).isEqualTo(java.time.Instant.parse("2026-12-31T18:00:00Z"));
        assertThat(PolicyYamlParser.parseExpiry("tomorrow")).isNull();
    }
}
