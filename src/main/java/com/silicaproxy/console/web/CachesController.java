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
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.time.Instant;

/**
 * Size of the caches and lookup of the API cache. Eviction goes through the external-validation
 * endpoint, the only one the proxy exposes (it also clears the API cache of the version).
 */
@Controller
public class CachesController {

    private final ProxyAdminClient admin;

    public CachesController(ProxyAdminClient admin) {
        this.admin = admin;
    }

    @GetMapping("/caches")
    public String overview(@RequestParam(required = false) @Nullable String q,
                           @RequestParam(required = false) @Nullable String eco,
                           HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        model.addAttribute("eco", ecosystem);
        model.addAttribute("q", q);
        model.addAttribute("stats", admin.cacheStats());
        model.addAttribute("breakdown", admin.apiCacheBreakdown());
        model.addAttribute("now", Instant.now());
        if (q != null && !q.isBlank()) {
            model.addAttribute("entries", admin.apiCacheEntries(ecosystem, q, 200));
        }
        return "caches";
    }
}
