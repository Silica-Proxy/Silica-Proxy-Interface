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
import com.silicaproxy.console.config.ConsoleProperties;
import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.AdminDtos.DecisionPage;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.service.DecisionSourceCatalog;
import com.silicaproxy.console.service.TimeRange;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.List;

/**
 * Decision explorer over the audit log.
 */
@Controller
public class DecisionsController {

    private static final int PAGE_SIZE = 50;
    private static final int CSV_MAX_ROWS = 100_000;
    private static final int CSV_PAGE = 1000;

    private final ProxyAdminClient admin;
    private final DecisionSourceCatalog sources;
    private final Duration maxRange;

    public DecisionsController(ProxyAdminClient admin, DecisionSourceCatalog sources, ConsoleProperties properties) {
        this.admin = admin;
        this.sources = sources;
        this.maxRange = Duration.ofDays(Math.max(1, properties.audit().maxRangeDays()));
    }

    /**
     * Raw filter values, echoed back into the form.
     */
    public record FilterForm(String range, @Nullable String from, @Nullable String to, @Nullable String verdict,
                             @Nullable String source, @Nullable String eco, @Nullable String pkg, @Nullable String version,
                             @Nullable String client) {
    }

    /**
     * A filter in use, shown as a chip above the table ; {@code removeQuery} is the query string without it.
     */
    public record ActiveFilter(String label, String value, String removeQuery) {
    }

    List<ActiveFilter> activeFilters(FilterForm f) {
        List<ActiveFilter> chips = new java.util.ArrayList<>();
        if (f.from() != null && !f.from().isBlank() || f.to() != null && !f.to().isBlank()) {
            String value = (f.from() == null || f.from().isBlank() ? "…" : f.from().replace('T', ' '))
                    + " → " + (f.to() == null || f.to().isBlank() ? "…" : f.to().replace('T', ' '));
            chips.add(new ActiveFilter(I18n.t("common.period"), value, queryString(
                    new FilterForm("24h", null, null, f.verdict(), f.source(), f.eco(), f.pkg(), f.version(), f.client()))));
        }
        if (f.verdict() != null) {
            chips.add(new ActiveFilter(I18n.t("common.verdict"), verdictLabel(f.verdict()), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), null, f.source(), f.eco(), f.pkg(), f.version(), f.client()))));
        }
        if (f.source() != null) {
            chips.add(new ActiveFilter(I18n.t("common.step"), sources.label(f.source()), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), f.verdict(), null, f.eco(), f.pkg(), f.version(), f.client()))));
        }
        if (f.eco() != null) {
            chips.add(new ActiveFilter(I18n.t("common.ecosystem"), f.eco(), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), f.verdict(), f.source(), null, f.pkg(), f.version(), f.client()))));
        }
        if (f.pkg() != null) {
            chips.add(new ActiveFilter(I18n.t("common.package"), f.pkg(), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), f.verdict(), f.source(), f.eco(), null, f.version(), f.client()))));
        }
        if (f.version() != null) {
            chips.add(new ActiveFilter(I18n.t("common.version"), f.version(), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), f.verdict(), f.source(), f.eco(), f.pkg(), null, f.client()))));
        }
        if (f.client() != null) {
            chips.add(new ActiveFilter(I18n.t("common.client"), f.client(), queryString(
                    new FilterForm(f.range(), f.from(), f.to(), f.verdict(), f.source(), f.eco(), f.pkg(), f.version(), null))));
        }
        return chips;
    }

    private static String verdictLabel(String verdict) {
        return switch (verdict) {
            case "RETRY" -> "429";
            case "WOULD_BLOCK" -> I18n.t("verdict.wouldBlock");
            case "WOULD_RETRY" -> I18n.t("verdict.wouldRetry");
            default -> verdict;
        };
    }

    @GetMapping("/decisions")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public String list(@RequestParam(defaultValue = "24h") String range,
                       @RequestParam(required = false) @Nullable String from,
                       @RequestParam(required = false) @Nullable String to,
                       @RequestParam(required = false) @Nullable String verdict,
                       @RequestParam(required = false) @Nullable String source,
                       @RequestParam(required = false) @Nullable String eco,
                       @RequestParam(required = false) @Nullable String pkg,
                       @RequestParam(required = false) @Nullable String version,
                       @RequestParam(required = false) @Nullable String client,
                       @RequestParam(required = false) @Nullable String before,
                       @RequestParam(required = false) @Nullable String live,
                       @RequestHeader(value = "HX-Request", required = false) @Nullable String htmx,
                       HttpServletRequest request, Model model) {
        String ecosystem = Ecosystems.resolve(eco, request);
        FilterForm form = new FilterForm(range, from, to, blankToNull(verdict), blankToNull(source), ecosystem, blankToNull(pkg),
                blankToNull(version), blankToNull(client));
        AuditFilter filter = toFilter(form);
        DecisionPage result = admin.decisions(filter, blankToNull(before), PAGE_SIZE);
        List<AuditRow> page = result.rowsOrEmpty();
        model.addAttribute("form", form);
        model.addAttribute("filter", filter);
        model.addAttribute("rows", page);
        model.addAttribute("nextCursor", result.nextCursor());
        model.addAttribute("newestCursor", page.isEmpty() ? null : Cursors.of(page.getFirst()));
        model.addAttribute("ranges", TimeRange.values());
        model.addAttribute("allSources", sources.ordered());
        model.addAttribute("query", queryString(form));
        model.addAttribute("activeFilters", activeFilters(form));
        model.addAttribute("customPeriod", form.from() != null && !form.from().isBlank() || form.to() != null && !form.to().isBlank());
        model.addAttribute("moreFilters", form.source() != null || form.version() != null || form.client() != null);
        model.addAttribute("live", live != null);
        model.addAttribute("liveStart", Cursors.of(Instant.now(), 0));
        if (htmx != null && before != null) {
            return "fragments/decisions :: rows";
        }
        return "decisions";
    }

    /**
     * Rows newer than {@code after} : polled by the live mode.
     */
    @GetMapping("/decisions/live")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public String live(@RequestParam String after,
                       @RequestParam(defaultValue = "24h") String range,
                       @RequestParam(required = false) @Nullable String verdict,
                       @RequestParam(required = false) @Nullable String source,
                       @RequestParam(required = false) @Nullable String eco,
                       @RequestParam(required = false) @Nullable String pkg,
                       @RequestParam(required = false) @Nullable String version,
                       @RequestParam(required = false) @Nullable String client,
                       HttpServletRequest request, Model model) {
        if (!Cursors.isValid(after)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "after");
        }
        FilterForm form = new FilterForm(range, null, null, blankToNull(verdict), blankToNull(source),
                Ecosystems.resolve(eco, request), blankToNull(pkg), blankToNull(version), blankToNull(client));
        AuditFilter base = toFilter(form);
        // Live mode always looks up to now, whatever window the page was opened with.
        Instant now = Instant.now();
        AuditFilter filter = new AuditFilter(now.minus(Duration.ofDays(1)), now.plusSeconds(60), base.verdict(),
                base.decisionSource(), base.ecosystem(), base.packageName(), base.version(), base.client());
        List<AuditRow> rows = admin.decisionsAfter(filter, after, PAGE_SIZE);
        model.addAttribute("rows", rows);
        model.addAttribute("newestCursor", rows.isEmpty() ? after : Cursors.of(rows.getFirst()));
        model.addAttribute("query", queryString(form));
        return "fragments/decisions :: liveRows";
    }

    @GetMapping("/decisions/{id}")
    public String detail(@PathVariable long id, @RequestParam String ts, Model model) {
        Instant timestamp;
        try {
            timestamp = Instant.parse(ts);
        } catch (java.time.format.DateTimeParseException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ts");
        }
        AuditRow row = admin.decision(id, timestamp)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, I18n.t("error.decisionNotFound")));
        model.addAttribute("row", row);
        model.addAttribute("source", sources.info(row.decisionSource()));
        if (row.decisionSource().startsWith("EXTERNAL_VALIDATION")) {
            try {
                model.addAttribute("events", admin.validationEvents(row.ecosystem(), row.packageName(), row.packageVersion()));
            } catch (com.silicaproxy.console.client.ProxyApiException e) {
                model.addAttribute("eventsError", e.getMessage());
            }
        }
        return "fragments/decisions :: detail";
    }

    @GetMapping("/decisions/export.csv")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public void export(@RequestParam(defaultValue = "24h") String range,
                       @RequestParam(required = false) @Nullable String from,
                       @RequestParam(required = false) @Nullable String to,
                       @RequestParam(required = false) @Nullable String verdict,
                       @RequestParam(required = false) @Nullable String source,
                       @RequestParam(required = false) @Nullable String eco,
                       @RequestParam(required = false) @Nullable String pkg,
                       @RequestParam(required = false) @Nullable String version,
                       @RequestParam(required = false) @Nullable String client,
                       HttpServletRequest request, HttpServletResponse response) throws IOException {
        FilterForm form = new FilterForm(range, from, to, blankToNull(verdict), blankToNull(source),
                Ecosystems.resolve(eco, request), blankToNull(pkg), blankToNull(version), blankToNull(client));
        AuditFilter filter = toFilter(form);
        response.setContentType("text/csv; charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"silicaproxy-decisions.csv\"");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        PrintWriter out = response.getWriter();
        out.println("timestamp,ecosystem,package,version,verdict,decision_source,reason,execution_time_ms,client_ip,client_id,"
                + "user_agent,full_url,validation_result,validation_service,validation_at,outcome");
        // Pages through the admin API : the console has no direct access to the audit table.
        String cursor = null;
        int written = 0;
        do {
            DecisionPage page = admin.decisions(filter, cursor, CSV_PAGE);
            for (AuditRow row : page.rowsOrEmpty()) {
                out.println(String.join(",", row.timestamp().toString(), csv(row.ecosystem()), csv(row.packageName()),
                        csv(row.packageVersion()), row.verdict(), row.decisionSource(), csv(row.reason()),
                        Integer.toString(row.executionTimeMs()), csv(row.clientIp()), csv(row.clientId()), csv(row.userAgent()),
                        csv(row.fullUrl()), csv(row.validationResult()), csv(row.validationService()),
                        row.validationAt() == null ? "" : row.validationAt().toString(), row.outcome().name()));
                written++;
            }
            cursor = page.nextCursor();
        } while (cursor != null && written < CSV_MAX_ROWS);
        out.flush();
    }

    AuditFilter toFilter(FilterForm form) {
        Instant now = Instant.now();
        Instant to = parseLocal(form.to(), now);
        Instant from = parseLocal(form.from(), TimeRange.parse(form.range(), TimeRange.H24).from(to));
        if (Duration.between(from, to).compareTo(maxRange) > 0) {
            from = to.minus(maxRange);
        }
        if (!from.isBefore(to)) {
            from = to.minus(Duration.ofHours(1));
        }
        return new AuditFilter(from, to, form.verdict(), form.source(), form.eco(), form.pkg(), form.version(), form.client());
    }

    private static Instant parseLocal(@Nullable String value, Instant fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return LocalDateTime.parse(value).atZone(ZoneId.systemDefault()).toInstant();
        } catch (DateTimeParseException e) {
            return fallback;
        }
    }

    private static @Nullable String blankToNull(@Nullable String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    static String queryString(FilterForm form) {
        StringBuilder sb = new StringBuilder("range=").append(enc(form.range()));
        append(sb, "from", form.from());
        append(sb, "to", form.to());
        append(sb, "verdict", form.verdict());
        append(sb, "source", form.source());
        append(sb, "eco", form.eco() == null ? "" : form.eco());
        append(sb, "pkg", form.pkg());
        append(sb, "version", form.version());
        append(sb, "client", form.client());
        return sb.toString();
    }

    private static void append(StringBuilder sb, String key, @Nullable String value) {
        if (value != null) {
            sb.append('&').append(key).append('=').append(enc(value));
        }
    }

    private static String enc(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    static String csv(@Nullable String value) {
        if (value == null) {
            return "";
        }
        String safe = value;
        // Neutralise spreadsheet formulas (CSV injection).
        if (!safe.isEmpty() && "=+-@\t\r".indexOf(safe.charAt(0)) >= 0) {
            safe = "'" + safe;
        }
        if (safe.contains(",") || safe.contains("\"") || safe.contains("\n") || safe.contains("\r")) {
            return "\"" + safe.replace("\"", "\"\"") + "\"";
        }
        return safe;
    }
}
