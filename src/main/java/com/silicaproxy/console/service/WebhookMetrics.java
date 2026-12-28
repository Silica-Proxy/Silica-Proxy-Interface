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

import com.silicaproxy.console.client.PrometheusSample;
import com.silicaproxy.console.client.PrometheusScraper;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.List;
import java.util.OptionalDouble;
import java.util.TreeSet;

/**
 * The proxy's webhook metrics, read from one scrape. The gauges of the pending events come from the proxy's database ;
 * the counters belong to the proxy instance that answered, and restart from 0 with it.
 */
record WebhookMetrics(PrometheusScraper.Snapshot metrics) {

    /** Label under which the proxy counts the events of the APIs that are no longer configured. */
    static final String REMOVED = "(removed)";
    /** An API that works receives an event within a minute or so, the first retries included within 15. */
    static final Duration STUCK_AFTER = Duration.ofMinutes(15);

    private static final String PREFIX = "silicaproxy_webhook_";
    private static final String DELIVERIES = PREFIX + "deliveries_total";
    private static final String PENDING = PREFIX + "pending";
    private static final String OLDEST_AGE = PREFIX + "pending_oldest_age_seconds";
    private static final String BLOCKS_LOST = PREFIX + "blocks_lost_total";

    /** False when the scrape failed, or when the proxy exposes no webhook metric : every figure is then unknown. */
    boolean available() {
        return metrics.available() && metrics.samples().stream().anyMatch(s -> s.name().startsWith(PREFIX));
    }

    /** Names of the APIs that have a metric, {@link #REMOVED} excluded. */
    List<String> services() {
        TreeSet<String> names = new TreeSet<>();
        metrics.find(PENDING).forEach(s -> names.add(s.label("service")));
        metrics.find(DELIVERIES).forEach(s -> names.add(s.label("service")));
        names.remove(REMOVED);
        names.remove("");
        return List.copyOf(names);
    }

    /** Calls to {@code service} that ended with {@code result} ; the proxy creates the counter at the first one. */
    @Nullable Long deliveries(String service, String result) {
        return available() ? count(DELIVERIES, s -> service.equals(s.label("service")) && result.equals(s.label("result"))) : null;
    }

    /** Null when unknown : no gauge, or NaN because the proxy could not read its database. */
    @Nullable Long pending(String service) {
        OptionalDouble value = metrics.value(PENDING, s -> service.equals(s.label("service")));
        return value.isPresent() ? (long) value.getAsDouble() : null;
    }

    /** Null when unknown or when nothing is pending. */
    @Nullable Duration oldestAge(String service) {
        OptionalDouble value = metrics.value(OLDEST_AGE, s -> service.equals(s.label("service")));
        return value.isPresent() && value.getAsDouble() > 0 ? Duration.ofSeconds((long) value.getAsDouble()) : null;
    }

    boolean stuck(String service) {
        Duration age = oldestAge(service);
        return age != null && age.compareTo(STUCK_AFTER) > 0;
    }

    /** Average duration of a call in milliseconds, null before the first one. */
    @Nullable Long averageCallMillis(String service) {
        OptionalDouble calls = metrics.value(PREFIX + "call_seconds_count", s -> service.equals(s.label("service")));
        OptionalDouble seconds = metrics.value(PREFIX + "call_seconds_sum", s -> service.equals(s.label("service")));
        if (calls.isEmpty() || seconds.isEmpty() || calls.getAsDouble() <= 0) {
            return null;
        }
        return Math.round(seconds.getAsDouble() * 1000 / calls.getAsDouble());
    }

    @Nullable Long analysisRuns(String type, String outcome) {
        return available() ? count(PREFIX + "analysis_runs_total",
                s -> type.equals(s.label("type")) && outcome.equals(s.label("outcome"))) : null;
    }

    @Nullable Long blocksLost() {
        return available() ? count(BLOCKS_LOST, s -> true) : null;
    }

    @Nullable Long blocksQueued() {
        OptionalDouble value = metrics.value(PREFIX + "blocks_queued");
        return value.isPresent() ? (long) value.getAsDouble() : null;
    }

    @Nullable Long lateVerdicts() {
        return available() ? count(PREFIX + "late_verdicts_total", s -> true) : null;
    }

    @Nullable Long existingCves() {
        return available() ? count(PREFIX + "analysis_existing_cves_total", s -> true) : null;
    }

    private long count(String name, java.util.function.Predicate<PrometheusSample> filter) {
        OptionalDouble value = metrics.value(name, filter);
        return value.isPresent() ? (long) value.getAsDouble() : 0;
    }
}
