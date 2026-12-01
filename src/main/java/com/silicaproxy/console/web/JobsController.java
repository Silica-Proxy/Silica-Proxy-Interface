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

import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyAdminClient;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Synchronizations and scheduled jobs.
 */
@Controller
public class JobsController {

    private final ProxyAdminClient admin;
    private final ProxyApiClient api;
    private final ActionRunner actions;

    public JobsController(ProxyAdminClient admin, ProxyApiClient api, ActionRunner actions) {
        this.admin = admin;
        this.api = api;
        this.actions = actions;
    }

    @GetMapping("/jobs")
    public String overview(@RequestParam(required = false) @Nullable String job, Model model) {
        var jobs = admin.jobs();
        var runs = admin.runs(job == null || job.isBlank() ? null : job, 100);
        model.addAttribute("jobs", jobs);
        model.addAttribute("runs", runs);
        // A job that ran but has no history : the proxy only records runs for some jobs (gitops-sync keeps none).
        model.addAttribute("noHistory", job != null && runs.isEmpty()
                && jobs.stream().anyMatch(j -> j.jobId().equals(job) && j.lastStartTime() != null));
        model.addAttribute("locks", admin.locks());
        model.addAttribute("job", job);
        try {
            model.addAttribute("syncStatus", api.syncStatus());
        } catch (ProxyApiException e) {
            model.addAttribute("syncStatusError", e.getMessage());
        }
        return "jobs";
    }

    @PostMapping("/jobs/vulnerability-sync")
    public String vulnerabilitySync(RedirectAttributes redirect) {
        actions.run("action.vulnerabilitySync", "vulnerabilities", api::forceVulnerabilitySync, redirect);
        return "redirect:/jobs";
    }

    @PostMapping("/jobs/gitops-sync")
    public String gitopsSync(RedirectAttributes redirect) {
        actions.run("action.gitopsSync", "gitops", api::forceGitOpsSync, redirect);
        return "redirect:/jobs";
    }
}
