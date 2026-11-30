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
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Translated label, badge style and explanation of every step of the proxy's decision pipeline
 * ({@code DecisionSource} in the proxy).
 */
@Component("sources")
public class DecisionSourceCatalog {

    /**
     * How a decision source is shown. {@code tone} is a CSS modifier : block, allow, retry, malware, info.
     */
    public record SourceInfo(String code, String label, String tone, String description) {
    }

    private static final Map<String, String> TONES = new LinkedHashMap<>();

    static {
        TONES.put("COMPANY_POLICY", "info");
        TONES.put("PUBLIC_VULN", "block");
        TONES.put("PUBLIC_VULN_MALWARE", "malware");
        TONES.put("PUBLIC_VULN_ANOMALY", "block");
        TONES.put("API_CACHE", "info");
        TONES.put("REGISTRY_NOT_FOUND", "info");
        TONES.put("REGISTRY_ERROR", "block");
        TONES.put("UPSTREAM_THROTTLED", "retry");
        TONES.put("REGISTRY_DEPRECATION", "block");
        TONES.put("REGISTRY_QUARANTINE", "block");
        TONES.put("EXTERNAL_VALIDATION", "block");
        TONES.put("EXTERNAL_VALIDATION_PENDING", "retry");
        TONES.put("EXTERNAL_VALIDATION_UNAVAILABLE", "retry");
        TONES.put("EXTERNAL_VALIDATION_CHAIN", "info");
        TONES.put("OSV_LIVE", "info");
        TONES.put("DEPS_DEV", "info");
        TONES.put("API_FALLBACK_ERROR", "block");
        TONES.put("UNIDENTIFIED_ARTIFACT", "block");
        TONES.put("DEFAULT", "info");
    }

    /**
     * Label and description in the current language ({@code source.<CODE>.label / .description}).
     */
    public SourceInfo info(String code) {
        String tone = TONES.get(code);
        if (tone == null) {
            return new SourceInfo(code, code, "info", I18n.t("source.unknown.description"));
        }
        return new SourceInfo(code, I18n.t("source." + code + ".label"), tone, I18n.t("source." + code + ".description"));
    }

    public String label(String code) {
        return info(code).label();
    }

    public String tone(String code) {
        return TONES.getOrDefault(code, "info");
    }

    public Map<String, SourceInfo> all() {
        Map<String, SourceInfo> all = new LinkedHashMap<>();
        TONES.keySet().forEach(code -> all.put(code, info(code)));
        return all;
    }

    public List<SourceInfo> ordered() {
        return TONES.keySet().stream().map(this::info).toList();
    }
}
