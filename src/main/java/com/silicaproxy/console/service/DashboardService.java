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

package com.silicaproxy.console.service;

import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.AdminDtos.Bucket;
import com.silicaproxy.console.client.AdminDtos.Count;
import com.silicaproxy.console.client.AdminDtos.StatusCount;
import com.silicaproxy.console.client.AdminDtos.Summary;
import com.silicaproxy.console.client.AdminDtos.Totals;
import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiException;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;

/**
 * Data of the dashboard.
 */
@Service
public class DashboardService {

    private static final int TOP = 10;
    private static final int RETRY_SAMPLE = 1000;

    private final ProxyAdminClient admin;
    private final PrometheusScraper prometheus;

    public DashboardService(ProxyAdminClient admin, PrometheusScraper prometheus) {
        this.admin = admin;
        this.prometheus = prometheus;
    }

    /**
     * Everything the dashboard shows for one window.
     *
     * @param securityP95Ms p95 of the time the security checks add to a download, from Prometheus (null if unknown)
     * @param awaitInProgress requests currently held while waiting for an async verdict (null if unknown)
     */
    /**
     * What became of the "retry later" requests, per request. A package is judged on the best answer the
     * external validation gave for it : an answer (allowed, then refused) wins over a timeout, which wins over nothing.
     *
     * @param validated the external service allowed the package
     * @param refused the external service refused the package
     * @param timedOut the service never answered in time
     * @param unanswered no answer recorded (still pending, or no validation event)
     * @param throttled upstream rate limiting, unrelated to validation
     * @param truncated only the newest {@value #SAMPLE} requests were looked at
     */
    public record RetryOutcome(long validated, long refused, long timedOut, long unanswered, long throttled,
                               boolean truncated) {
        public static final int SAMPLE = RETRY_SAMPLE;
    }

    public record Dashboard(
            TimeRange range,
            Totals totals,
            List<Bucket> series,
            List<Count> blocksBySource,
            List<Count> topPackages,
            List<Count> topClients,
            List<Count> wouldBlockChecks,
            List<Count> wouldRetryChecks,
            List<Count> topWouldBlockPackages,
            long pendingValidations,
            long answeredValidations,
            @Nullable RetryOutcome retryOutcome,
            @Nullable Double securityP95Ms,
            @Nullable Integer awaitInProgress) {

        public Dashboard {
            series = List.copyOf(series);
            blocksBySource = List.copyOf(blocksBySource);
            topPackages = List.copyOf(topPackages);
            topClients = List.copyOf(topClients);
            wouldBlockChecks = List.copyOf(wouldBlockChecks);
            wouldRetryChecks = List.copyOf(wouldRetryChecks);
            topWouldBlockPackages = List.copyOf(topWouldBlockPackages);
        }

        public long maxBlocksBySource() {
            return blocksBySource.stream().mapToLong(Count::count).max().orElse(1);
        }
    }

    public Dashboard build(TimeRange range, @Nullable String ecosystem) {
        Instant to = Instant.now();
        Instant from = range.from(to);
        PrometheusScraper.Snapshot metrics = prometheus.current();
        OptionalDouble p95 = metrics.value("silicaproxy_controller_security_overhead_seconds",
                s -> "0.95".equals(s.label("quantile")) && "allow".equals(s.label("decision")));
        OptionalDouble await = metrics.value("silicaproxy_external_validation_await_in_progress");
        List<StatusCount> statusCounts = admin.validationStatusCounts();
        long pending = statusCounts.stream()
                .filter(c -> "PENDING".equals(c.status()))
                .mapToLong(StatusCount::count).sum();
        long answered = statusCounts.stream()
                .filter(c -> !"PENDING".equals(c.status()))
                .mapToLong(StatusCount::count).sum();
        RetryOutcome retryOutcome = retryOutcome(from, to, ecosystem);
        Summary summary = admin.summary(from, to, ecosystem, range.bucket(), TOP);
        return new Dashboard(
                range,
                summary.totals(),
                orEmpty(summary.series()),
                orEmpty(summary.blocksBySource()),
                orEmpty(summary.topPackages()),
                orEmpty(summary.topClients()),
                summary.wouldBlockChecks(),
                summary.wouldRetryChecks(),
                orEmpty(summary.topWouldBlockPackages()),
                pending,
                answered,
                retryOutcome,
                p95.isPresent() ? p95.getAsDouble() * 1000 : null,
                await.isPresent() ? (int) await.getAsDouble() : null);
    }

    private @Nullable RetryOutcome retryOutcome(Instant from, Instant to, @Nullable String ecosystem) {
        try {
            AuditFilter filter = new AuditFilter(from, to, "RETRY", null, ecosystem, null, null, null);
            List<AuditRow> rows = admin.decisions(filter, null, RETRY_SAMPLE).rowsOrEmpty();
            return classify(rows, rows.size() >= RETRY_SAMPLE);
        } catch (ProxyApiException e) {
            return null; // the breakdown is a bonus : never break the dashboard for it
        }
    }

    static RetryOutcome classify(List<AuditRow> rows, boolean truncated) {
        Map<String, Integer> best = new HashMap<>();
        for (AuditRow row : rows) {
            best.merge(packageKey(row), rank(row), Math::max);
        }
        long validated = 0, refused = 0, timedOut = 0, unanswered = 0, throttled = 0;
        for (AuditRow row : rows) {
            if ("UPSTREAM_THROTTLED".equals(row.decisionSource())) {
                throttled++;
                continue;
            }
            switch (best.get(packageKey(row))) {
                case 3 -> validated++;
                case 2 -> refused++;
                case 1 -> timedOut++;
                default -> unanswered++;
            }
        }
        return new RetryOutcome(validated, refused, timedOut, unanswered, throttled, truncated);
    }

    private static String packageKey(AuditRow row) {
        return row.ecosystem() + '\u0000' + row.packageName() + '\u0000' + row.packageVersion();
    }

    private static int rank(AuditRow row) {
        if ("ALLOWED".equals(row.validationVerdict())) {
            return 3;
        }
        if ("BLOCKED".equals(row.validationVerdict())) {
            return 2;
        }
        return "TIMEOUT".equals(row.validationEvent()) ? 1 : 0;
    }

    private static <T> List<T> orEmpty(@Nullable List<T> list) {
        return list == null ? List.of() : list;
    }
}
