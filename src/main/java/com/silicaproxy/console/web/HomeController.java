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
import com.silicaproxy.console.client.AdminDtos.Bucket;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.service.DashboardService;
import com.silicaproxy.console.service.StatusService;
import com.silicaproxy.console.service.DashboardService.Dashboard;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import tools.jackson.databind.json.JsonMapper;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Login page, dashboard and the global ecosystem filter.
 */
@Controller
public class HomeController {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final DashboardService dashboardService;
    private final StatusService statusService;

    public HomeController(DashboardService dashboardService, StatusService statusService) {
        this.dashboardService = dashboardService;
        this.statusService = statusService;
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    /**
     * The dashboard page : its header right away, the figures loaded by {@link #dashboardBody} so a slow proxy
     * does not leave the page blank.
     */
    @GetMapping("/")
    public String dashboard(@RequestParam(defaultValue = "24h") String range, Model model) {
        model.addAttribute("ranges", TimeRange.values());
        model.addAttribute("range", TimeRange.parse(range, TimeRange.H24));
        return "dashboard";
    }

    @GetMapping("/dashboard/body")
    public String dashboardBody(@RequestParam(defaultValue = "24h") String range, HttpServletRequest request, Model model) {
        TimeRange timeRange = TimeRange.parse(range, TimeRange.H24);
        model.addAttribute("range", timeRange);
        model.addAttribute("status", statusService.current());
        try {
            Dashboard dashboard = dashboardService.build(timeRange, Ecosystems.selected(request));
            model.addAttribute("dashboard", dashboard);
            // An instance that enforces and never observed anything keeps its usual dashboard.
            boolean observation = dashboard.totals().observed() || statusService.current().observing();
            model.addAttribute("observation", observation);
            model.addAttribute("chartJson", chartJson(dashboard, observation));
        } catch (ProxyApiException e) {
            model.addAttribute("errorMessage", e.getMessage());
            return "fragments/dashboard-body :: error";
        }
        return "fragments/dashboard-body :: figures";
    }

    @GetMapping("/prefs/ecosystem")
    public String ecosystem(@RequestParam(required = false) @Nullable String eco,
                            @RequestParam(required = false) @Nullable String back, HttpServletRequest request,
                            HttpServletResponse response) {
        Ecosystems.select(eco, request, response);
        return Redirects.to(back, "/");
    }

    static String chartJson(Dashboard dashboard, boolean observation) {
        DateTimeFormatter format = DateTimeFormatter.ofPattern("day".equals(dashboard.range().bucket()) ? I18n.t("format.chartDay") : "HH:mm")
                .withZone(ZoneId.systemDefault());
        List<Bucket> series = dashboard.series();
        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("labels", series.stream().map(b -> format.format(b.start())).toList());
        List<Map<String, Object>> datasets = new ArrayList<>(List.of(
                Map.of("label", "ALLOW", "color", "allow", "data", series.stream().map(Bucket::allowed).toList()),
                Map.of("label", "BLOCK", "color", "block", "data", series.stream().map(Bucket::blocked).toList()),
                Map.of("label", I18n.t("verdict.retry"), "color", "retry", "data", series.stream().map(Bucket::retryLater).toList())));
        if (observation) {
            datasets.add(Map.of("label", I18n.t("verdict.wouldBlock"), "color", "would",
                    "data", series.stream().map(Bucket::wouldBlock).toList()));
        }
        spec.put("series", datasets);
        return JSON.writeValueAsString(spec);
    }
}
