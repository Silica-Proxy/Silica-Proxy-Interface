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

import java.time.Duration;
import java.time.Instant;

/**
 * Time windows offered by the console. Every audit query is bounded by one of them : the audit table
 * is partitioned by month and can be huge.
 */
public enum TimeRange {
    H1("1h", Duration.ofHours(1), "minute"),
    H6("6h", Duration.ofHours(6), "hour"),
    H24("24h", Duration.ofHours(24), "hour"),
    D7("7d", Duration.ofDays(7), "day"),
    D30("30d", Duration.ofDays(30), "day");

    private final String label;
    private final Duration duration;
    private final String bucket;

    TimeRange(String label, Duration duration, String bucket) {
        this.label = label;
        this.duration = duration;
        this.bucket = bucket;
    }

    /**
     * Value used in URLs ("7d"). The displayed label is translated : {@code Formats#range}.
     */
    public String label() {
        return label;
    }

    public Duration duration() {
        return duration;
    }

    /**
     * {@code date_trunc} unit used to draw this range as a time series.
     */
    public String bucket() {
        return bucket;
    }

    public Instant from(Instant now) {
        return now.minus(duration);
    }

    /**
     * Earlier console versions wrote days as "7j" / "30j" : bookmarked links keep working.
     */
    private String legacyLabel() {
        return label.endsWith("d") ? label.substring(0, label.length() - 1) + "j" : label;
    }

    public static TimeRange parse(String value, TimeRange fallback) {
        for (TimeRange range : values()) {
            if (range.name().equalsIgnoreCase(value) || range.label.equalsIgnoreCase(value) || range.legacyLabel().equalsIgnoreCase(value)) {
                return range;
            }
        }
        return fallback;
    }
}
