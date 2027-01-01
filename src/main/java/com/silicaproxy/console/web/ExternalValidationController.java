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
import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyDtos.EvictionResult;
import com.silicaproxy.console.client.AdminDtos.CallCount;
import com.silicaproxy.console.client.AdminDtos.ServiceCount;
import com.silicaproxy.console.client.AdminDtos.StatusCount;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.service.ProxyRules;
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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * External validators : per-service statistics, pending queue, permanent BLOCKED verdicts, targeted eviction.
 */
@Controller
public class ExternalValidationController {

    /** Period of the calls. */
    private static final TimeRange PERIOD = TimeRange.H24;

    private final ProxyAdminClient admin;
    private final PrometheusScraper prometheus;
    private final ProxyApiClient api;
    private final ActionRunner actions;

    public ExternalValidationController(ProxyAdminClient admin, PrometheusScraper prometheus, ProxyApiClient api,
                                        ActionRunner actions) {
        this.admin = admin;
        this.prometheus = prometheus;
        this.api = api;
        this.actions = actions;
    }

    /**
     * Everything known about one validator.
     *
     * @param calls exchanges of the last {@link #PERIOD} by result, from the proxy's database
     */
    public record ServiceStats(String name, Map<String, Long> cacheByStatus, long blockedVerdicts, Map<String, Long> calls,
                               String modes, @Nullable String state) {
        public ServiceStats {
            // Sorted : Map.copyOf has an order of its own, different on each replica.
            cacheByStatus = Collections.unmodifiableMap(new TreeMap<>(cacheByStatus));
            calls = Collections.unmodifiableMap(new TreeMap<>(calls));
        }

        /** Its BLOCKED verdicts and pending scans count in the proxy's decision (unknown configuration : assumed). */
        public boolean enforced() {
            return state == null || "active".equals(state);
        }

        public long errors() {
            return calls.getOrDefault("ERROR", 0L) + calls.getOrDefault("TRIGGER_ERROR", 0L) + calls.getOrDefault("UNKNOWN_VERDICT", 0L);
        }
    }

    @GetMapping("/external-validation")
    public String overview(@RequestParam(required = false) @Nullable String q,
                           @RequestParam(required = false) @Nullable String eco,
                           HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        List<StatusCount> counts = admin.validationStatusCounts();
        List<ServiceCount> verdictCounts = admin.blockedVerdictCounts();
        PrometheusScraper.Snapshot metrics = prometheus.current();
        List<CallCount> calls = List.of();
        String callsError = null;
        try {
            calls = admin.validationCallSummary(PERIOD.from(Instant.now())).rowsOrEmpty();
        } catch (ProxyApiException e) {
            callsError = e.endpointUnknown() ? I18n.t("ev.callsTooOld", e.status()) : String.valueOf(e.getMessage());
        }

        TreeSet<String> names = new TreeSet<>();
        counts.forEach(c -> names.add(c.service()));
        verdictCounts.forEach(c -> names.add(c.service()));
        calls.forEach(c -> names.add(c.service()));
        Map<String, ProxyRules.ExternalService> configured = externalServices();
        if (configured != null) {
            names.addAll(configured.keySet());
        }
        names.remove("");
        List<CallCount> counted = calls;
        List<ServiceStats> services = names.stream().map(name -> {
            Map<String, Long> byStatus = new TreeMap<>();
            TreeSet<String> modes = new TreeSet<>();
            counts.stream().filter(c -> c.service().equals(name)).forEach(c -> {
                byStatus.merge(c.status(), c.count(), Long::sum);
                modes.add(c.mode());
            });
            Map<String, Long> callsByResult = new TreeMap<>();
            counted.stream().filter(c -> c.service().equals(name)).forEach(c -> {
                callsByResult.merge(c.result(), c.count(), Long::sum);
                // History recovered from before the proxy recorded it has no mode.
                if (!"UNKNOWN".equals(c.mode())) {
                    modes.add(c.mode());
                }
            });
            long blocked = verdictCounts.stream().filter(c -> c.service().equals(name)).mapToLong(ServiceCount::count).sum();
            if (configured != null && configured.containsKey(name)) {
                modes.add(configured.get(name).mode().toUpperCase(java.util.Locale.ROOT));
            }
            return new ServiceStats(name, byStatus, blocked, callsByResult, String.join(" / ", modes), state(configured, name));
        }).toList();

        model.addAttribute("eco", ecosystem);
        model.addAttribute("q", q);
        model.addAttribute("services", services);
        Map<String, String> states = new TreeMap<>();
        services.forEach(sv -> {
            if (sv.state() != null) {
                states.put(sv.name(), sv.state());
            }
        });
        model.addAttribute("serviceStates", states);
        model.addAttribute("callsError", callsError);
        model.addAttribute("period", PERIOD);
        model.addAttribute("awaitInProgress", metrics.value("silicaproxy_external_validation_await_in_progress"));
        model.addAttribute("pending", admin.pendingValidations(200));
        model.addAttribute("rejected", admin.rejectedCallbacks(50));
        model.addAttribute("verdicts", admin.blockedVerdicts(ecosystem, q, 200));
        model.addAttribute("now", Instant.now());
        return "external-validation";
    }

    /** Services the proxy runs, read from its effective configuration ; {@code null} when unknown. */
    private @Nullable Map<String, ProxyRules.ExternalService> externalServices() {
        try {
            return new ProxyRules(admin.config().propertiesOrEmpty()).externalServices();
        } catch (ProxyApiException e) {
            return null;
        }
    }

    /** active, disabled, nonBlocking, removed (data left in the proxy's tables), or null when the configuration is unknown. */
    static @Nullable String state(@Nullable Map<String, ProxyRules.ExternalService> configured, String name) {
        if (configured == null) {
            return null;
        }
        ProxyRules.ExternalService service = configured.get(name);
        if (service == null) {
            return "removed";
        }
        String why = service.ignoredBecause();
        return why == null ? "active" : why;
    }

    @PostMapping("/external-validation/evict")
    public String evict(@RequestParam String eco, @RequestParam String name, @RequestParam String version,
                        @RequestParam(required = false) @Nullable String back, RedirectAttributes redirect) {
        String target = eco + ":" + name + "@" + version;
        actions.run("action.evict", target, () -> {
            EvictionResult result = api.evictExternalValidation(Ecosystems.require(eco), name.strip(), version.strip());
            return result.total() == 0
                    ? I18n.t("action.evict.nothing", target)
                    : I18n.t("action.evict.done", target, result.externalValidationCache(), result.externalValidationVerdicts(),
                    result.apiCache());
        }, redirect);
        return Redirects.to(back, "/external-validation");
    }
}
