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

import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.time.Instant;

/**
 * Package versions downloaded through the proxy, then found dangerous.
 */
@Controller
public class DangerousDownloadsController {

    private static final int MAX_ROWS = 200;

    private final ProxyAdminClient admin;

    public DangerousDownloadsController(ProxyAdminClient admin) {
        this.admin = admin;
    }

    /**
     * Without {@code range}, the proxy uses the window of its analysis.
     */
    @GetMapping("/downloads/dangerous")
    public String list(@RequestParam(required = false) @Nullable String range,
                       @RequestParam(required = false) @Nullable String eco,
                       @RequestParam(defaultValue = "false") boolean malwareOnly,
                       HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        TimeRange selected = range == null || range.isBlank() ? null : TimeRange.parse(range, TimeRange.D30);
        model.addAttribute("eco", ecosystem);
        model.addAttribute("range", selected);
        model.addAttribute("ranges", TimeRange.values());
        model.addAttribute("malwareOnly", malwareOnly);
        try {
            model.addAttribute("result", admin.dangerousDownloads(selected == null ? null : selected.from(Instant.now()),
                    ecosystem, malwareOnly, MAX_ROWS));
        } catch (ProxyApiException e) {
            if (!e.endpointUnknown()) {
                throw e;
            }
            model.addAttribute("proxyTooOld", e.status());
        }
        return "dangerous-downloads";
    }
}
