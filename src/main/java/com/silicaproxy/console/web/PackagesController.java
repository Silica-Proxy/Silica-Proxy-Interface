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
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.client.ProxyDtos.EvictionResult;
import com.silicaproxy.console.service.PackageDetailService;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Package search and package page. Package names go in query parameters : npm scoped names contain a slash.
 */
@Controller
public class PackagesController {

    private static final int SUGGEST_MIN_LENGTH = 2;
    private static final int TOP_BLOCKED = 10;
    private static final int SUGGEST_MAX = 15;
    private static final int SUGGEST_SCAN = 200;
    private static final Duration SUGGEST_WINDOW = Duration.ofDays(7);

    private final PackageDetailService packageDetailService;
    private final ProxyAdminClient admin;
    private final ProxyApiClient api;
    private final ActionRunner actions;

    public PackagesController(PackageDetailService packageDetailService, ProxyAdminClient admin, ProxyApiClient api,
                              ActionRunner actions) {
        this.packageDetailService = packageDetailService;
        this.admin = admin;
        this.api = api;
        this.actions = actions;
    }

    @GetMapping("/packages")
    public String search(@RequestParam(required = false) @Nullable String eco,
                         @RequestParam(required = false) @Nullable String name,
                         @RequestParam(required = false) @Nullable String version,
                         HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        if (name != null && !name.isBlank() && ecosystem != null) {
            return "redirect:" + viewUrl(ecosystem, name.strip(), version);
        }
        model.addAttribute("eco", ecosystem == null ? "npm" : ecosystem);
        try {
            Instant now = Instant.now();
            var summary = admin.summary(now.minus(TimeRange.D7.duration()), now, ecosystem, TimeRange.D7.bucket(), TOP_BLOCKED);
            model.addAttribute("topBlocked", summary.topPackages() == null ? List.of() : summary.topPackages());
        } catch (ProxyApiException e) {
            model.addAttribute("topBlocked", List.of());
        }
        model.addAttribute("name", name);
        model.addAttribute("version", version);
        if (name != null && !name.isBlank()) {
            model.addAttribute("formError", I18n.t("packages.chooseEcosystem"));
        }
        return "packages/search";
    }

    /**
     * Package names requested recently that start with {@code q} : feeds the autocompletion of the package fields.
     */
    @GetMapping(value = "/packages/suggest", produces = "application/json")
    @ResponseBody
    public List<String> suggest(@RequestParam(required = false) @Nullable String eco,
                                @RequestParam(required = false) @Nullable String q, HttpServletRequest request) {
        String ecosystem = Ecosystems.resolve(eco, request);
        String prefix = q == null ? "" : q.strip();
        if (ecosystem == null || prefix.length() < SUGGEST_MIN_LENGTH || prefix.contains("*")) {
            return List.of();
        }
        Instant now = Instant.now();
        try {
            return admin.distinctDecisions(now.minus(SUGGEST_WINDOW), now, ecosystem, List.of(prefix + "*"), SUGGEST_SCAN).stream()
                    .map(d -> d.packageName())
                    .distinct()
                    .limit(SUGGEST_MAX)
                    .toList();
        } catch (ProxyApiException e) {
            return List.of();
        }
    }

    /**
     * The "what to do" box of a version, loaded on its own by the decision details.
     */
    @GetMapping("/packages/advice")
    public String advice(@RequestParam String eco, @RequestParam String name, @RequestParam String version, Model model) {
        try {
            model.addAttribute("pkg", packageDetailService.load(Ecosystems.require(eco), name.strip(), version));
        } catch (ProxyApiException e) {
            return "fragments/advice :: none";
        }
        return "fragments/advice :: advice";
    }

    @GetMapping("/packages/view")
    public String view(@RequestParam String eco, @RequestParam String name,
                       @RequestParam(required = false) @Nullable String version, Model model) {
        model.addAttribute("pkg", packageDetailService.load(Ecosystems.require(eco), name.strip(), version));
        return "packages/view";
    }

    @PostMapping("/packages/revalidate")
    public String revalidate(@RequestParam String eco, @RequestParam String name, @RequestParam String version,
                             @RequestParam(required = false) @Nullable String back, RedirectAttributes redirect) {
        String target = eco + ":" + name + "@" + version;
        actions.run("action.revalidate", target, () -> {
            EvictionResult result = api.evictExternalValidation(Ecosystems.require(eco), name, version);
            return I18n.t("action.revalidate.done", target, result.externalValidationCache(), result.externalValidationVerdicts(),
                    result.apiCache());
        }, redirect);
        return Redirects.to(back, viewUrl(eco, name, version));
    }

    static String viewUrl(String eco, String name, @Nullable String version) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromPath("/packages/view")
                .queryParam("eco", eco).queryParam("name", name);
        if (version != null && !version.isBlank()) {
            builder.queryParam("version", version.strip());
        }
        return builder.encode().build().toUriString();
    }
}
