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
                    action: block
                    reason: confusion
                  - package: lodash
                    version: "4.17.21"
                    action: ALLOW
                """);
        assertThat(rules).containsExactly(
                new SimulationPolicyInput("@acme/*", "*", "BLOCK", "confusion"),
                new SimulationPolicyInput("lodash", "4.17.21", "ALLOW", null));
    }

    @Test
    void acceptsABareList() {
        assertThat(PolicyYamlParser.parse("- package: x\n  action: block\n")).hasSize(1);
    }

    @Test
    void rejectsInvalidRules() {
        assertThatThrownBy(() -> PolicyYamlParser.parse("")).hasMessageContaining("No rules");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules: [")).hasMessageContaining("Invalid YAML");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - action: block\n")).hasMessageContaining("package");
        assertThatThrownBy(() -> PolicyYamlParser.parse("rules:\n  - package: x\n    action: deny\n")).hasMessageContaining("allow or block");
        assertThatThrownBy(() -> PolicyYamlParser.parse("foo: bar")).hasMessageContaining("rules");
    }
}
