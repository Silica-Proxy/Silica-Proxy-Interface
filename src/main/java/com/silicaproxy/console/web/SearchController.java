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
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The search box of the top bar : guesses what was typed and opens the matching page.
 *
 * <ul>
 *   <li>an advisory identifier ({@code GHSA-…}, {@code CVE-…}, {@code MAL-…}…) → the advisory page, or the
 *       vulnerability search when it is not in the local database ;</li>
 *   <li>an IP address, or {@code client:<id>} → the decisions of that client ;</li>
 *   <li>{@code eco:name@version}, {@code name@version} or {@code name} → the package page, the ecosystem being
 *       the one typed, the global filter, guessed from the name, or the only one where the package was requested.</li>
 * </ul>
 */
@Controller
public class SearchController {

    private static final Pattern ADVISORY = Pattern.compile("^(GHSA|CVE|MAL|PYSEC|OSV|GO|RUSTSEC|GSD|SNYK)-[\\w.-]+$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-fA-F]*:[0-9a-fA-F:]*:[0-9a-fA-F.]*$");
    private static final Duration SEEN_WINDOW = Duration.ofDays(31);

    private final ProxyAdminClient admin;

    public SearchController(ProxyAdminClient admin) {
        this.admin = admin;
    }

    @GetMapping("/search")
    public String search(@RequestParam(required = false) @Nullable String q, HttpServletRequest request) {
        String query = q == null ? "" : q.strip();
        if (query.isEmpty()) {
            return "redirect:/packages";
        }
        if (ADVISORY.matcher(query).matches()) {
            return "redirect:" + advisoryUrl(query);
        }
        if (IPV4.matcher(query).matches() || IPV6.matcher(query).matches()) {
            return "redirect:" + clientUrl(query);
        }
        if (query.regionMatches(true, 0, "client:", 0, 7) && query.length() > 7) {
            return "redirect:" + clientUrl(query.substring(7).strip());
        }
        return "redirect:" + packageUrl(query, Ecosystems.selected(request));
    }

    private String advisoryUrl(String query) {
        String id = normalizeAdvisory(query);
        try {
            if (!admin.advisory(id).isEmpty()) {
                return UriComponentsBuilder.fromPath("/vulnerabilities/{id}").buildAndExpand(id).encode().toUriString();
            }
        } catch (ProxyApiException e) {
            // Falls back to the search page, which shows the error.
        }
        return UriComponentsBuilder.fromPath("/vulnerabilities").queryParam("q", query).encode().build().toUriString();
    }

    static String normalizeAdvisory(String query) {
        // GHSA identifiers are lower case after the prefix, the others upper case.
        if (query.regionMatches(true, 0, "GHSA-", 0, 5)) {
            return "GHSA-" + query.substring(5).toLowerCase(Locale.ROOT);
        }
        return query.toUpperCase(Locale.ROOT);
    }

    private static String clientUrl(String client) {
        return UriComponentsBuilder.fromPath("/decisions").queryParam("range", "7d").queryParam("client", client)
                .encode().build().toUriString();
    }

    private String packageUrl(String query, @Nullable String globalEcosystem) {
        String rest = query;
        String ecosystem = null;
        int colon = rest.indexOf(':');
        if (colon > 0 && Ecosystems.normalize(rest.substring(0, colon)) != null) {
            ecosystem = Ecosystems.normalize(rest.substring(0, colon));
            rest = rest.substring(colon + 1).strip();
        }
        String name = rest;
        String version = null;
        int at = rest.lastIndexOf('@');
        int eq = rest.indexOf("==");
        if (eq > 0) {
            name = rest.substring(0, eq);
            version = rest.substring(eq + 2);
        } else if (at > 0) {
            name = rest.substring(0, at);
            version = rest.substring(at + 1);
        }
        name = name.strip();
        if (version != null && version.isBlank()) {
            version = null;
        }
        if (ecosystem == null) {
            ecosystem = guessEcosystem(name, globalEcosystem);
        }
        if (ecosystem == null) {
            UriComponentsBuilder builder = UriComponentsBuilder.fromPath("/packages").queryParam("eco", "").queryParam("name", name);
            if (version != null) {
                builder.queryParam("version", version);
            }
            return builder.encode().build().toUriString();
        }
        return PackagesController.viewUrl(ecosystem, name, version);
    }

    private @Nullable String guessEcosystem(String name, @Nullable String globalEcosystem) {
        if (globalEcosystem != null) {
            return globalEcosystem;
        }
        if (name.startsWith("@")) {
            return "npm";
        }
        if (name.contains(":")) {
            return "maven";
        }
        List<String> seen = new ArrayList<>();
        Instant from = Instant.now().minus(SEEN_WINDOW);
        for (String eco : Ecosystems.ALL) {
            try {
                if (!admin.versionsSeen(eco, name, from, 1).isEmpty()) {
                    seen.add(eco);
                }
            } catch (ProxyApiException e) {
                // An unreachable proxy leaves the choice to the user.
                return null;
            }
        }
        return seen.size() == 1 ? seen.getFirst() : null;
    }
}
