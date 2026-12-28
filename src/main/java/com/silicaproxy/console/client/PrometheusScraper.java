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

package com.silicaproxy.console.client;

import com.silicaproxy.console.config.ConsoleProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.OptionalDouble;
import java.util.function.Predicate;

/**
 * Scrapes the proxy's {@code /actuator/prometheus} and keeps the result for a few seconds, so a page
 * that reads several gauges triggers a single scrape.
 */
@Component
public class PrometheusScraper {

    private static final Logger LOG = LoggerFactory.getLogger(PrometheusScraper.class);
    private static final Duration CACHE_TTL = Duration.ofSeconds(10);

    private final ProxyApiClient client;
    private final String path;
    private final Clock clock;

    private volatile Snapshot snapshot = new Snapshot(List.of(), Instant.EPOCH, false);

    public PrometheusScraper(ProxyApiClient client, ConsoleProperties properties) {
        this.client = client;
        this.path = properties.proxy().prometheusPath();
        this.clock = Clock.systemUTC();
    }

    /**
     * Samples of the last scrape. {@link Snapshot#available()} is false when the proxy could not be scraped.
     */
    public Snapshot current() {
        Snapshot current = snapshot;
        Instant now = clock.instant();
        if (current.scrapedAt().plus(CACHE_TTL).isAfter(now)) {
            return current;
        }
        synchronized (this) {
            if (snapshot.scrapedAt().plus(CACHE_TTL).isAfter(now)) {
                return snapshot;
            }
            try {
                snapshot = new Snapshot(PrometheusTextParser.parse(client.actuatorText(path)), now, true);
            } catch (ProxyApiException e) {
                LOG.debug("Prometheus scrape failed : {}", e.getMessage());
                snapshot = new Snapshot(List.of(), now, false);
            }
            return snapshot;
        }
    }

    /**
     * Forgets the last scrape : the next read asks the proxy again.
     */
    public void invalidate() {
        snapshot = new Snapshot(List.of(), Instant.EPOCH, false);
    }

    /**
     * Result of one scrape.
     */
    public record Snapshot(List<PrometheusSample> samples, Instant scrapedAt, boolean available) {

        public Snapshot {
            samples = List.copyOf(samples);
        }

        public List<PrometheusSample> find(String name) {
            return samples.stream().filter(s -> s.name().equals(name)).toList();
        }

        public OptionalDouble value(String name) {
            return value(name, s -> true);
        }

        public OptionalDouble value(String name, Predicate<PrometheusSample> filter) {
            return samples.stream()
                    .filter(s -> s.name().equals(name) && filter.test(s) && !Double.isNaN(s.value()))
                    .mapToDouble(PrometheusSample::value)
                    .findFirst();
        }

        public double sum(String name) {
            return samples.stream().filter(s -> s.name().equals(name) && !Double.isNaN(s.value()))
                    .mapToDouble(PrometheusSample::value).sum();
        }
    }
}
