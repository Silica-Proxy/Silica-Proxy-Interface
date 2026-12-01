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
import com.silicaproxy.console.client.AdminDtos.InventoryRow;
import com.silicaproxy.console.client.AdminDtos.VersionSeen;
import com.silicaproxy.console.client.AdminDtos.VulnDetail;
import com.silicaproxy.console.client.ProxyAdminClient;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Local vulnerability database.
 */
@Controller
public class VulnerabilitiesController {

    private static final Duration SEEN_WINDOW = Duration.ofDays(30);

    private final ProxyAdminClient admin;

    public VulnerabilitiesController(ProxyAdminClient admin) {
        this.admin = admin;
    }

    @GetMapping("/vulnerabilities")
    public String overview(@RequestParam(required = false) @Nullable String q,
                           @RequestParam(required = false) @Nullable String eco,
                           HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        List<InventoryRow> inventory = admin.vulnerabilityInventory();
        Map<String, Map<String, Long>> bySource = new TreeMap<>();
        Map<String, Long> totalsByEco = new LinkedHashMap<>();
        Ecosystems.ALL.forEach(e -> totalsByEco.put(e, 0L));
        long malware = 0;
        for (InventoryRow row : inventory) {
            bySource.computeIfAbsent(row.source(), k -> new TreeMap<>()).merge(row.ecosystem(), row.total(), Long::sum);
            totalsByEco.merge(row.ecosystem(), row.total(), Long::sum);
            malware += row.malware();
        }
        model.addAttribute("eco", ecosystem);
        model.addAttribute("q", q);
        model.addAttribute("bySource", bySource);
        model.addAttribute("totalsByEco", totalsByEco);
        model.addAttribute("total", inventory.stream().mapToLong(InventoryRow::total).sum());
        model.addAttribute("malwareTotal", malware);
        if (q != null && !q.isBlank()) {
            model.addAttribute("results", admin.searchVulnerabilities(q, ecosystem, 100));
        }
        model.addAttribute("recentMalware", admin.recentMalware(ecosystem, 15));
        // The ecosystem/package of an anomaly are those of the WRONG outer advisory ; the package actually blocked is the
        // suspicious "name@version", possibly of another ecosystem : never filtered by ecosystem.
        model.addAttribute("anomalies", admin.anomalies(null, 50));
        model.addAttribute("failed", admin.failedAdvisories(100));
        model.addAttribute("mappings", admin.severityMappings());
        return "vulnerabilities/index";
    }

    /**
     * An advisory, its affected packages and which of their versions the proxy saw recently.
     */
    public record AffectedPackage(VulnDetail detail, List<VersionSeen> seen) {
        public AffectedPackage {
            seen = List.copyOf(seen);
        }
    }

    @GetMapping("/vulnerabilities/{id}")
    public String detail(@PathVariable String id, Model model) {
        List<VulnDetail> details = admin.advisory(id);
        if (details.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, I18n.t("error.unknownAdvisory", id));
        }
        Instant from = Instant.now().minus(SEEN_WINDOW);
        List<AffectedPackage> affected = details.stream()
                .map(d -> new AffectedPackage(d, admin.versionsSeen(d.row().ecosystem(), d.row().packageName(), from, 30)))
                .toList();
        model.addAttribute("id", id);
        model.addAttribute("first", details.getFirst());
        model.addAttribute("affected", affected);
        return "vulnerabilities/detail";
    }
}
