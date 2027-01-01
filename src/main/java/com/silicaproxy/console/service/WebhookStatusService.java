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

import com.silicaproxy.console.client.AdminDtos.DeliveryCounts;
import com.silicaproxy.console.client.PrometheusScraper;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.config.I18n;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The APIs the proxy calls (webhooks) : their settings from the effective configuration, the events sent and given up from
 * the journal of the proxy, the other figures from the metrics. Any source may be missing ; what it would have told is then null, never 0.
 */
@Service
public class WebhookStatusService {

    private static final String PREFIX = "webhooks.";
    private static final String ENDPOINTS = PREFIX + "endpoints.";
    private static final String URL = ".url";
    private static final List<String> EVENTS =
            List.of("danger-already-downloaded", "danger-blocked", "rule-blocked", "unverified-blocked");
    /** Period of the events sent and given up. */
    public static final TimeRange PERIOD = TimeRange.H24;
    private static final List<String> ANALYSES = List.of("FULL", "MALWARE");

    private final ProxyAdminClient admin;
    private final PrometheusScraper prometheus;

    public WebhookStatusService(ProxyAdminClient admin, PrometheusScraper prometheus) {
        this.admin = admin;
        this.prometheus = prometheus;
    }

    /** What the configuration allows to say. */
    public enum State {
        READY,
        /** The proxy has the feature, but no API to call. */
        NO_API,
        /** The proxy is older than the webhooks. */
        UNSUPPORTED,
        /** The APIs are only known by the metrics they have. */
        CONFIG_UNAVAILABLE
    }

    /**
     * Settings of an API.
     *
     * @param url    without credentials nor query string, null when it cannot be read safely
     * @param events subscribed events, as in the property names
     * @param repeat delay before the same block is sent again (zero : every block is sent), null when unknown
     */
    public record Settings(@Nullable String url, boolean enabled, List<String> events, @Nullable Duration repeat,
                           boolean allowInternalNetwork, boolean includeUrlParams) {
        public Settings {
            events = List.copyOf(events);
        }
    }

    /**
     * Deliveries of an API, null when unknown.
     *
     * @param pending   events not received yet (read by the proxy from its database)
     * @param oldestAge age of the oldest of them, null also when there is none
     * @param sent      events of the last {@link #PERIOD} received by the API (proxy's database), like {@code failed}
     * @param failed    events of the same period given up
     * @param retried   failed calls, to be tried again : this counter and the next figures come from the proxy instance
     *                  that answered, since its startup
     */
    public record Deliveries(@Nullable Long pending, @Nullable Duration oldestAge, boolean stuck, @Nullable Long sent,
                             @Nullable Long failed, @Nullable Long retried, @Nullable Long expired, @Nullable Long averageCallMillis) {
    }

    /**
     * An API to call.
     *
     * @param settings null when the configuration is unavailable
     */
    public record Api(String name, @Nullable Settings settings, Deliveries deliveries) {
    }

    /**
     * Checks of the packages already downloaded, of one type (FULL or MALWARE).
     */
    public record AnalysisRuns(String type, @Nullable Long success, @Nullable Long failure, @Nullable Long dropped) {
    }

    /**
     * Everything the page shows.
     *
     * @param configError      why the configuration is unavailable
     * @param countsError      why the events sent and given up are unknown
     * @param metricsAvailable false when none of the other figures is known
     * @param removed          deliveries of the APIs that are no longer configured
     * @param analysed         false when no active API wants the packages already downloaded : no analysis runs
     */
    public record WebhookStatus(State state, @Nullable String configError, @Nullable String countsError,
                                boolean metricsAvailable, boolean observing, @Nullable String mode, @Nullable String lookbackDays, List<Api> apis, Deliveries removed,
                                boolean analysed, List<AnalysisRuns> analyses, @Nullable Long lateVerdicts,
                                @Nullable Long existingCves, @Nullable Long blocksQueued, @Nullable Long blocksLost) {
        public WebhookStatus {
            apis = List.copyOf(apis);
            analyses = List.copyOf(analyses);
        }

        public boolean hasRemoved() {
            return positive(removed.pending()) || positive(removed.failed()) || positive(removed.expired());
        }

        private static boolean positive(@Nullable Long value) {
            return value != null && value > 0;
        }
    }

    public WebhookStatus load() {
        Map<String, String> properties = Map.of();
        String error = null;
        try {
            properties = admin.config().propertiesOrEmpty();
            if (properties.isEmpty()) {
                error = I18n.t("config.noProperties");
            }
        } catch (ProxyApiException e) {
            error = String.valueOf(e.getMessage());
        }
        // Without any API there is nothing to count, and a proxy older than the webhooks has no such endpoint.
        Counts counts = error == null && configuredNames(properties).isEmpty() ? new Counts(List.of(), null) : counts();
        return build(properties, error, counts, prometheus.current());
    }

    /**
     * Events sent and given up by API.
     *
     * @param rows null when unknown, {@code error} then tells why
     */
    record Counts(@Nullable List<DeliveryCounts> rows, @Nullable String error) {

        private @Nullable Long sent(String name) {
            return rows == null ? null : rows.stream().filter(r -> name.equals(r.endpoint())).mapToLong(DeliveryCounts::sent).sum();
        }

        private @Nullable Long failed(String name) {
            return rows == null ? null : rows.stream().filter(r -> name.equals(r.endpoint())).mapToLong(DeliveryCounts::failed).sum();
        }

        /** What belongs to none of {@code names}, as one API. */
        private Counts others(List<String> names) {
            return rows == null ? this : new Counts(rows.stream().filter(r -> !names.contains(r.endpoint()))
                    .map(r -> new DeliveryCounts(WebhookMetrics.REMOVED, r.sent(), r.failed())).toList(), error);
        }
    }

    private Counts counts() {
        try {
            return new Counts(admin.deliverySummary(PERIOD.from(Instant.now())).rowsOrEmpty(), null);
        } catch (ProxyApiException e) {
            return new Counts(null, e.endpointUnknown() ? I18n.t("webhooks.countsTooOld", e.status()) : String.valueOf(e.getMessage()));
        }
    }

    static WebhookStatus build(Map<String, String> properties, @Nullable String configError, Counts counts,
                               PrometheusScraper.Snapshot snapshot) {
        WebhookMetrics metrics = new WebhookMetrics(snapshot);
        List<String> names = configError == null ? configuredNames(properties) : metrics.services();
        List<Api> apis = names.stream()
                .map(name -> new Api(name, configError == null ? settings(properties, name) : null,
                        deliveries(metrics, counts, name)))
                .toList();
        String mode = properties.get("enforcement.mode");
        boolean observing = "OBSERVE".equalsIgnoreCase(mode);
        boolean analysed = configError != null || !observing && apis.stream().map(Api::settings)
                .anyMatch(s -> s != null && s.enabled() && s.events().contains(EVENTS.getFirst()));
        List<AnalysisRuns> analyses = ANALYSES.stream().map(type -> new AnalysisRuns(type, metrics.analysisRuns(type, "SUCCESS"),
                metrics.analysisRuns(type, "FAILURE"), metrics.analysisRuns(type, "DROPPED"))).toList();
        // Without the configuration, nothing tells a removed API from one that has no metric yet.
        Counts removed = configError == null ? counts.others(names) : new Counts(null, null);
        return new WebhookStatus(state(properties, configError, apis), configError, counts.error(), metrics.available(), observing, mode,
                properties.get(PREFIX + "lookback-days"), apis, deliveries(metrics, removed, WebhookMetrics.REMOVED), analysed, analyses,
                metrics.lateVerdicts(), metrics.existingCves(), metrics.blocksQueued(), metrics.blocksLost());
    }

    private static State state(Map<String, String> properties, @Nullable String configError, List<Api> apis) {
        if (configError != null) {
            return State.CONFIG_UNAVAILABLE;
        }
        if (properties.keySet().stream().noneMatch(key -> key.startsWith(PREFIX))) {
            return State.UNSUPPORTED;
        }
        return apis.isEmpty() ? State.NO_API : State.READY;
    }

    // The url is mandatory. A name is kept as written in the configuration, so it may hold dots.
    private static List<String> configuredNames(Map<String, String> properties) {
        return properties.keySet().stream()
                .filter(WebhookStatusService::isEndpointUrl)
                .map(key -> key.substring(ENDPOINTS.length(), key.length() - URL.length()))
                .sorted().toList();
    }

    /** Whether {@code key} is the URL of an API, relative to {@code silicaproxy.}. */
    static boolean isEndpointUrl(String key) {
        return key.startsWith(ENDPOINTS) && key.endsWith(URL) && key.length() > ENDPOINTS.length() + URL.length();
    }

    private static Settings settings(Map<String, String> properties, String name) {
        String prefix = ENDPOINTS + name + ".";
        return new Settings(displayUrl(properties.get(prefix + "url")), isTrue(properties, prefix + "enabled"),
                EVENTS.stream().filter(event -> isTrue(properties, prefix + event)).toList(),
                minutes(properties.get(prefix + "repeat-blocked-after-minutes")),
                isTrue(properties, prefix + "allow-internal-network"), isTrue(properties, prefix + "include-url-params"));
    }

    private static Deliveries deliveries(WebhookMetrics metrics, Counts counts, String name) {
        return new Deliveries(metrics.pending(name), metrics.oldestAge(name), metrics.stuck(name), counts.sent(name),
                counts.failed(name), metrics.deliveries(name, "RETRY"), metrics.deliveries(name, "EXPIRED"),
                metrics.averageCallMillis(name));
    }

    private static boolean isTrue(Map<String, String> properties, String key) {
        return "true".equals(properties.get(key));
    }

    private static @Nullable Duration minutes(@Nullable String value) {
        try {
            return value == null ? null : Duration.ofMinutes(Long.parseLong(value));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Scheme, host, port and path only : credentials and query string may hold a secret. Null when it is not a valid URL. */
    static @Nullable String displayUrl(@Nullable String url) {
        if (url == null) {
            return null;
        }
        try {
            URI uri = URI.create(url);
            if (uri.getScheme() == null || uri.getHost() == null) {
                return null;
            }
            String port = uri.getPort() < 0 ? "" : ":" + uri.getPort();
            return uri.getScheme() + "://" + uri.getHost() + port + (uri.getRawPath() == null ? "" : uri.getRawPath());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
