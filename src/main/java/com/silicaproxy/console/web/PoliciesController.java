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

package com.silicaproxy.console.web;

import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyDtos.SimulationPolicyInput;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.service.PolicyImpactService;
import com.silicaproxy.console.service.PolicyYamlParser;
import com.silicaproxy.console.service.StatusService;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.time.Instant;
import java.util.List;

/**
 * GitOps policies : list, evaluator, simulator with impact replay.
 */
@Controller
public class PoliciesController {

    static final String DEFAULT_YAML = """
            rules:
              - package: "@acme/*"
                version: "*"
                action: block
                reason: "Dependency confusion: internal namespace"
            """;

    private final ProxyAdminClient admin;
    private final ProxyApiClient api;
    private final PolicyImpactService impactService;
    private final ActionRunner actions;
    private final StatusService statusService;

    public PoliciesController(ProxyAdminClient admin, ProxyApiClient api, PolicyImpactService impactService,
                              ActionRunner actions, StatusService statusService) {
        this.admin = admin;
        this.api = api;
        this.impactService = impactService;
        this.actions = actions;
        this.statusService = statusService;
    }

    @GetMapping("/policies")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public String list(@RequestParam(required = false) @Nullable String eco,
                       @RequestParam(required = false) @Nullable String q,
                       @RequestParam(required = false) @Nullable String action,
                       @RequestParam(required = false) @Nullable String evalEco,
                       @RequestParam(required = false) @Nullable String evalPkg,
                       @RequestParam(required = false) @Nullable String evalVersion,
                       @RequestParam(required = false) @Nullable String simPkg,
                       @RequestParam(required = false) @Nullable String simVersion,
                       @RequestParam(required = false) @Nullable String simEco,
                       HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        model.addAttribute("eco", ecosystem);
        model.addAttribute("q", q);
        model.addAttribute("action", action);
        model.addAttribute("policies", admin.policies(ecosystem, q, action));
        model.addAttribute("now", Instant.now());
        model.addAttribute("gitops", admin.job("gitops-sync").orElse(null));
        model.addAttribute("evalEco", Ecosystems.normalize(evalEco) == null ? (ecosystem == null ? "npm" : ecosystem) : evalEco);
        model.addAttribute("evalPkg", evalPkg);
        model.addAttribute("evalVersion", evalVersion);
        if (evalPkg != null && !evalPkg.isBlank() && evalVersion != null && !evalVersion.isBlank()) {
            try {
                model.addAttribute("evaluation", api.evaluatePolicy(Ecosystems.require(evalEco), evalPkg.strip(), evalVersion.strip()));
            } catch (ProxyApiException | IllegalArgumentException e) {
                model.addAttribute("evaluationError", e.getMessage());
            }
        }
        // Prefilled simulator, e.g. from "Propose an exception" on a package page.
        String simEcosystem = Ecosystems.normalize(simEco) == null ? (ecosystem == null ? "npm" : ecosystem) : simEco;
        model.addAttribute("simEco", simEcosystem);
        model.addAttribute("simPkg", simPkg == null ? "" : simPkg);
        model.addAttribute("simVersion", simVersion == null ? "" : simVersion);
        model.addAttribute("simYaml", simPkg == null || simPkg.isBlank() ? DEFAULT_YAML : exceptionYaml(simPkg, simVersion));
        model.addAttribute("ranges", TimeRange.values());
        return "policies";
    }

    @PostMapping("/policies/simulate")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public String simulate(@RequestParam String simEco,
                           @RequestParam String yaml,
                           @RequestParam(required = false) @Nullable String simPkg,
                           @RequestParam(required = false) @Nullable String simVersion,
                           @RequestParam(defaultValue = "false") boolean replay,
                           @RequestParam(defaultValue = "7d") String replayRange,
                           Model model) {
        try {
            String ecosystem = Ecosystems.require(simEco);
            List<SimulationPolicyInput> rules = PolicyYamlParser.parse(yaml);
            model.addAttribute("rules", rules);
            if (simPkg != null && !simPkg.isBlank() && simVersion != null && !simVersion.isBlank()) {
                model.addAttribute("single", impactService.simulateOne(ecosystem, simPkg.strip(), simVersion.strip(), rules));
                model.addAttribute("singleTarget", simPkg.strip() + "@" + simVersion.strip());
            }
            if (replay) {
                model.addAttribute("observing", statusService.current().observing());
                model.addAttribute("impact", impactService.impact(ecosystem, rules, TimeRange.parse(replayRange, TimeRange.D7)));
            }
            model.addAttribute("simEco", ecosystem);
        } catch (IllegalArgumentException | ProxyApiException e) {
            model.addAttribute("simulationError", e.getMessage());
        }
        return "fragments/simulation :: simulationResult";
    }

    @PostMapping("/policies/gitops-sync")
    public String gitopsSync(RedirectAttributes redirect) {
        actions.run("action.gitopsSync", "gitops", api::forceGitOpsSync, redirect);
        return "redirect:/policies";
    }

    static String exceptionYaml(String pkg, @Nullable String version) {
        String v = version == null || version.isBlank() ? "*" : version.strip();
        return "rules:\n"
                + "  - package: \"" + pkg.strip().replace("\"", "") + "\"\n"
                + "    version: \"" + v.replace("\"", "") + "\"\n"
                + "    action: allow\n"
                + "    reason: \"" + I18n.t("policies.exceptionReason") + "\"\n";
    }
}
