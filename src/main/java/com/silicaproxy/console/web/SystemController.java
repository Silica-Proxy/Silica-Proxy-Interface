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

import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.config.ConsoleProperties;
import com.silicaproxy.console.service.AdminActionJournal;
import com.silicaproxy.console.service.ConfigViewService;
import com.silicaproxy.console.service.StatusService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.nio.charset.StandardCharsets;

/**
 * System page (health, CA, throttling, admin journal) and configuration page.
 */
@Controller
public class SystemController {

    private final StatusService statusService;
    private final PrometheusScraper prometheus;
    private final ProxyApiClient api;
    private final AdminActionJournal journal;
    private final ConfigViewService configViewService;
    private final ConsoleProperties properties;

    public SystemController(StatusService statusService, PrometheusScraper prometheus, ProxyApiClient api,
                            AdminActionJournal journal, ConfigViewService configViewService, ConsoleProperties properties) {
        this.statusService = statusService;
        this.prometheus = prometheus;
        this.api = api;
        this.journal = journal;
        this.configViewService = configViewService;
        this.properties = properties;
    }

    @GetMapping("/system")
    public String system(Model model) {
        PrometheusScraper.Snapshot metrics = prometheus.current();
        model.addAttribute("system", statusService.current());
        model.addAttribute("metricsAvailable", metrics.available());
        model.addAttribute("throttled", metrics.find("silicaproxy_upstream_throttled_total"));
        model.addAttribute("journal", journal.recent());
        model.addAttribute("proxyBaseUrl", properties.proxy().baseUrl());
        return "system";
    }

    /**
     * "Retry" of the outage banner : checks the proxy again now instead of waiting for the cached status to expire.
     */
    @GetMapping("/status/refresh")
    public String refreshStatus(@org.springframework.web.bind.annotation.RequestParam(required = false)
                                @org.jspecify.annotations.Nullable String back) {
        statusService.invalidate();
        return Redirects.to(back, "/");
    }

    @GetMapping("/system/ca.pem")
    public ResponseEntity<byte[]> caCertificate() {
        try {
            byte[] pem = api.caCertificatePem().getBytes(StandardCharsets.UTF_8);
            return ResponseEntity.ok()
                    .contentType(MediaType.parseMediaType("application/x-pem-file"))
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"silicaproxy-ca.crt\"")
                    .body(pem);
        } catch (ProxyApiException e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).contentType(MediaType.TEXT_PLAIN)
                    .body(e.getMessage().getBytes(StandardCharsets.UTF_8));
        }
    }

    @GetMapping("/configuration")
    public String configuration(Model model) {
        model.addAttribute("config", configViewService.load());
        return "configuration";
    }
}
