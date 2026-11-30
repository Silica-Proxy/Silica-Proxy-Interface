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
import com.silicaproxy.console.service.DashboardService;
import com.silicaproxy.console.service.DashboardService.Dashboard;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import tools.jackson.databind.json.JsonMapper;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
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

    public HomeController(DashboardService dashboardService) {
        this.dashboardService = dashboardService;
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/")
    public String dashboard(@RequestParam(defaultValue = "24h") String range, HttpSession session, Model model) {
        TimeRange timeRange = TimeRange.parse(range, TimeRange.H24);
        model.addAttribute("ranges", TimeRange.values());
        Dashboard dashboard = dashboardService.build(timeRange, Ecosystems.selected(session));
        model.addAttribute("range", timeRange);
        model.addAttribute("dashboard", dashboard);
        model.addAttribute("chartJson", chartJson(dashboard));
        return "dashboard";
    }

    @GetMapping("/prefs/ecosystem")
    public String ecosystem(@RequestParam(required = false) @Nullable String eco,
                            @RequestParam(required = false) @Nullable String back, HttpSession session) {
        String normalized = Ecosystems.normalize(eco);
        if (normalized == null) {
            session.removeAttribute(Ecosystems.SESSION_KEY);
        } else {
            session.setAttribute(Ecosystems.SESSION_KEY, normalized);
        }
        return Redirects.to(back, "/");
    }

    static String chartJson(Dashboard dashboard) {
        DateTimeFormatter format = DateTimeFormatter.ofPattern("day".equals(dashboard.range().bucket()) ? I18n.t("format.chartDay") : "HH:mm")
                .withZone(ZoneId.systemDefault());
        List<Bucket> series = dashboard.series();
        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("labels", series.stream().map(b -> format.format(b.start())).toList());
        spec.put("series", List.of(
                Map.of("label", "ALLOW", "color", "allow", "data", series.stream().map(Bucket::allowed).toList()),
                Map.of("label", "BLOCK", "color", "block", "data", series.stream().map(Bucket::blocked).toList()),
                Map.of("label", I18n.t("verdict.retry"), "color", "retry", "data", series.stream().map(Bucket::retryLater).toList())));
        return JSON.writeValueAsString(spec);
    }
}
