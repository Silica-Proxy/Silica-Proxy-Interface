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

import com.silicaproxy.console.config.I18n;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.text.NumberFormat;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Display helpers called from the templates ({@code ${@fmt.ago(...)}}).
 */
@Component("fmt")
public class Formats {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);

    private final ZoneId zone = ZoneId.systemDefault();

    public String dateTime(@Nullable Instant instant) {
        return instant == null ? "—" : pattern("format.dateTime").format(instant.atZone(zone));
    }

    public String time(@Nullable Instant instant) {
        return instant == null ? "—" : TIME.format(instant.atZone(zone));
    }

    /**
     * Time of day for today's instants, full date otherwise.
     */
    public String smart(@Nullable Instant instant) {
        if (instant == null) {
            return "—";
        }
        boolean today = instant.atZone(zone).toLocalDate().equals(Instant.now().atZone(zone).toLocalDate());
        return today ? time(instant) : dateTime(instant);
    }

    public String day(@Nullable Instant instant) {
        return instant == null ? "—" : pattern("format.day").format(instant.atZone(zone));
    }

    public String iso(@Nullable Instant instant) {
        return instant == null ? "" : instant.toString();
    }

    /**
     * "3 min ago" / "in 2 h".
     */
    /** Time elapsed since {@code instant} ("2 min"), for "since …" sentences. */
    public String since(@Nullable Instant instant) {
        if (instant == null) {
            return "";
        }
        Duration d = Duration.between(instant, Instant.now());
        return span(d.isNegative() ? Duration.ZERO : d);
    }

    public String ago(@Nullable Instant instant) {
        if (instant == null) {
            return I18n.t("time.never");
        }
        Duration d = Duration.between(instant, Instant.now());
        if (d.isNegative()) {
            return I18n.t("time.in", span(d.negated()));
        }
        return d.toSeconds() < 5 ? I18n.t("time.justNow") : I18n.t("time.ago", span(d));
    }

    public String span(@Nullable Duration duration) {
        if (duration == null) {
            return "—";
        }
        long s = duration.toSeconds();
        if (s < 60) {
            return s + " s";
        }
        if (s < 3600) {
            return s / 60 + " min";
        }
        if (s < 172_800) {
            return s / 3600 + " h" + (s % 3600 >= 60 && s < 36_000 ? " " + (s % 3600) / 60 + " min" : "");
        }
        return s / 86_400 + " " + I18n.t("time.daysUnit");
    }

    /**
     * Elapsed time between two instants, whatever their order.
     */
    public String between(@Nullable Instant from, @Nullable Instant to) {
        return from == null || to == null ? "—" : span(Duration.between(from, to).abs());
    }

    public String millis(@Nullable Number ms) {

        if (ms == null) {
            return "—";
        }
        long value = ms.longValue();
        return value < 1000 ? value + " ms" : span(Duration.ofMillis(value));
    }

    public String number(@Nullable Number value) {
        return value == null ? "—" : NumberFormat.getIntegerInstance(I18n.locale()).format(value);
    }

    public String decimal(@Nullable Number value, int digits) {
        if (value == null) {
            return "—";
        }
        NumberFormat format = NumberFormat.getNumberInstance(I18n.locale());
        format.setMaximumFractionDigits(digits);
        format.setMinimumFractionDigits(digits);
        return format.format(value);
    }

    public String percent(double value) {
        return I18n.t("format.percent", decimal(value, value < 10 ? 1 : 0));
    }

    public String severity(@Nullable Double cvss) {
        if (cvss == null) {
            return "UNKNOWN";
        }
        if (cvss >= 9.0) {
            return "CRITICAL";
        }
        if (cvss >= 7.0) {
            return "HIGH";
        }
        if (cvss >= 4.0) {
            return "MEDIUM";
        }
        return cvss > 0 ? "LOW" : "NONE";
    }

    public String ecosystemLabel(@Nullable String ecosystem) {
        if (ecosystem == null) {
            return I18n.t("common.all");
        }
        return switch (ecosystem) {
            case "npm" -> "npm";
            case "pypi" -> "PyPI";
            case "maven" -> "Maven";
            default -> ecosystem;
        };
    }

    /**
     * Display label of a time range ("7d" / "7 j").
     */
    public String range(TimeRange range) {
        return I18n.t("range." + range.name());
    }

    public String truncate(@Nullable String text, int max) {
        if (text == null) {
            return "";
        }
        return text.length() <= max ? text : text.substring(0, max) + "…";
    }

    private static DateTimeFormatter pattern(String code) {
        return DateTimeFormatter.ofPattern(I18n.t(code), I18n.locale());
    }
}
