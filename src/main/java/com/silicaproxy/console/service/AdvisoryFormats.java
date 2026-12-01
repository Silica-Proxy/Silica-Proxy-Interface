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

import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Turns the JSON columns of an advisory (affected versions, OSV ranges, related identifiers) into
 * values a template can show, instead of raw JSON. Exposed to templates as {@code @advisory}.
 */
@Component("advisory")
public class AdvisoryFormats {

    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    /**
     * Elements of a JSON array of strings ; an unreadable value is returned as a single element.
     */
    public List<String> strings(@Nullable String json) {
        JsonNode node = read(json);
        if (node == null) {
            return json == null || json.isBlank() ? List.of() : List.of(json);
        }
        List<String> values = new ArrayList<>();
        if (node.isArray()) {
            node.forEach(n -> values.add(n.isString() ? n.asString() : n.toString()));
        } else {
            values.add(node.isString() ? node.asString() : node.toString());
        }
        return values;
    }

    /**
     * OSV ranges ({@code [{"type": ..., "events": [{"introduced": ...}, {"fixed": ...}]}]}) as readable
     * intervals, e.g. {@code ≥ 1.0.0, < 1.2.3}. An unreadable value is returned as is.
     */
    public List<Range> ranges(@Nullable String json) {
        JsonNode node = read(json);
        if (node == null || !node.isArray()) {
            return json == null || json.isBlank() || "[]".equals(json.trim()) ? List.of() : List.of(new Range("", json));
        }
        List<Range> ranges = new ArrayList<>();
        for (JsonNode range : node) {
            String type = range.path("type").asString("");
            List<String> intervals = new ArrayList<>();
            String start = null;
            for (JsonNode event : range.path("events")) {
                if (event.has("introduced")) {
                    if (start != null) {
                        intervals.add(start);
                    }
                    String v = event.get("introduced").asString();
                    boolean exclusive = event.path("exclusive").asBoolean(false);
                    start = "0".equals(v) ? "*" : (exclusive ? "> " : "≥ ") + v;
                } else if (event.has("fixed")) {
                    intervals.add(join(start, "< " + event.get("fixed").asString()));
                    start = null;
                } else if (event.has("last_affected")) {
                    intervals.add(join(start, "≤ " + event.get("last_affected").asString()));
                    start = null;
                } else if (event.has("limit")) {
                    intervals.add(join(start, "< " + event.get("limit").asString()));
                    start = null;
                }
            }
            if (start != null) {
                intervals.add(start);
            }
            ranges.add(new Range(type, String.join(" · ", intervals)));
        }
        return ranges;
    }

    /**
     * Public page of an advisory identifier, or {@code null} when none is known.
     */
    public @Nullable String url(@Nullable String id) {
        if (id == null) {
            return null;
        }
        String upper = id.toUpperCase(Locale.ROOT);
        if (upper.startsWith("CVE-")) {
            return "https://nvd.nist.gov/vuln/detail/" + upper;
        }
        if (upper.startsWith("GHSA-")) {
            return "https://github.com/advisories/" + id;
        }
        if (upper.startsWith("MAL-") || upper.startsWith("OSV-") || upper.startsWith("PYSEC-")) {
            return "https://osv.dev/vulnerability/" + id;
        }
        return null;
    }

    private static String join(@Nullable String start, String end) {
        return start == null || "*".equals(start) ? end : start + ", " + end;
    }

    private static @Nullable JsonNode read(@Nullable String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return MAPPER.readTree(json);
        } catch (JacksonException e) {
            return null;
        }
    }

    /**
     * One OSV range : its type (SEMVER, ECOSYSTEM, GIT) and its intervals.
     */
    public record Range(String type, String intervals) {
    }
}
