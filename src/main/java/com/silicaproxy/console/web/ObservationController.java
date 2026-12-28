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

import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.service.ObservationService;
import com.silicaproxy.console.service.ObservationService.ObservedVersion;
import com.silicaproxy.console.service.ObservationService.PurgeList;
import com.silicaproxy.console.service.StatusService;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

/**
 * Observation mode : what was downloaded and would be refused, and what to do before enforcing.
 */
@Controller
public class ObservationController {

    /** Versions listed on the page ; the CSV has them all. */
    private static final int SHOWN_VERSIONS = 200;

    private final ObservationService observationService;
    private final StatusService statusService;

    public ObservationController(ObservationService observationService, StatusService statusService) {
        this.observationService = observationService;
        this.statusService = statusService;
    }

    /**
     * The page header ; the figures, which may take several calls to the proxy, are loaded by {@link #body}.
     */
    @GetMapping("/observation")
    public String page(@RequestParam(defaultValue = "30d") String range, @RequestParam(required = false) @Nullable String eco,
                       HttpServletRequest request, Model model) {
        model.addAttribute("ranges", TimeRange.values());
        model.addAttribute("range", TimeRange.parse(range, TimeRange.D30));
        model.addAttribute("eco", Ecosystems.resolve(eco, request));
        return "observation";
    }

    @GetMapping("/observation/body")
    public String body(@RequestParam(defaultValue = "30d") String range, @RequestParam(required = false) @Nullable String eco,
                       HttpServletRequest request, Model model) {
        TimeRange timeRange = TimeRange.parse(range, TimeRange.D30);
        String ecosystem = Ecosystems.resolve(eco, request);
        model.addAttribute("range", timeRange);
        model.addAttribute("eco", ecosystem);
        model.addAttribute("status", statusService.current());
        model.addAttribute("shownVersions", SHOWN_VERSIONS);
        model.addAttribute("screenCap", ObservationService.SCREEN_DECISIONS);
        model.addAttribute("exportCap", ObservationService.EXPORT_DECISIONS);
        try {
            model.addAttribute("observation", observationService.build(timeRange, ecosystem));
        } catch (ProxyApiException e) {
            model.addAttribute("errorMessage", e.getMessage());
            return "fragments/observation :: error";
        }
        return "fragments/observation :: figures";
    }

    /**
     * The versions to purge. A list cut by the cap says so in its file name.
     */
    @GetMapping("/observation/purge.csv")
    public void export(@RequestParam(defaultValue = "30d") String range, @RequestParam(required = false) @Nullable String eco,
                       HttpServletRequest request, HttpServletResponse response) throws IOException {
        PurgeList purge = observationService.export(TimeRange.parse(range, TimeRange.D30), Ecosystems.resolve(eco, request));
        response.setContentType("text/csv; charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"silicaproxy-purge-list"
                + (purge.truncated() ? "-truncated" : "") + ".csv\"");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        PrintWriter out = response.getWriter();
        out.println("ecosystem,package,version,malware,decision_source,reason,refused_after_scan,downloads,first_download,last_download,"
                + "client_count,clients,example_url");
        for (ObservedVersion v : purge.versions()) {
            out.println(String.join(",", csv(v.ecosystem()), csv(v.packageName()), csv(v.version()), Boolean.toString(v.malware()),
                    csv(v.source()), csv(v.reason()), Boolean.toString(v.refusedSince()), Long.toString(v.downloads()),
                    v.firstSeen().toString(), v.lastSeen().toString(), Integer.toString(v.clientCount()),
                    csv(String.join(" ", v.clients())), csv(v.url())));
        }
        out.flush();
    }

    private static String csv(@Nullable String value) {
        return DecisionsController.csv(value);
    }
}
