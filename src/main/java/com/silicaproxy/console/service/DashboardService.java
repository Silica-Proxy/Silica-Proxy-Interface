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
import com.silicaproxy.console.client.ProxyAdminClient;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.OptionalDouble;

/**
 * Data of the dashboard.
 */
@Service
public class DashboardService {

    private static final int TOP = 10;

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
    public record Dashboard(
            TimeRange range,
            Totals totals,
            List<Bucket> series,
            List<Count> blocksBySource,
            List<Count> topPackages,
            List<Count> topClients,
            long pendingValidations,
            @Nullable Double securityP95Ms,
            @Nullable Integer awaitInProgress) {

        public Dashboard {
            series = List.copyOf(series);
            blocksBySource = List.copyOf(blocksBySource);
            topPackages = List.copyOf(topPackages);
            topClients = List.copyOf(topClients);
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
        long pending = admin.validationStatusCounts().stream()
                .filter(c -> "PENDING".equals(c.status()))
                .mapToLong(StatusCount::count).sum();
        Summary summary = admin.summary(from, to, ecosystem, range.bucket(), TOP);
        return new Dashboard(
                range,
                summary.totals(),
                orEmpty(summary.series()),
                orEmpty(summary.blocksBySource()),
                orEmpty(summary.topPackages()),
                orEmpty(summary.topClients()),
                pending,
                p95.isPresent() ? p95.getAsDouble() * 1000 : null,
                await.isPresent() ? (int) await.getAsDouble() : null);
    }

    private static <T> List<T> orEmpty(@Nullable List<T> list) {
        return list == null ? List.of() : list;
    }
}
