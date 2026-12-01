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

package com.silicaproxy.console.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.support.AbstractFlashMapManager;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Carries flash attributes (the message shown after an action) to the next page in a signed cookie instead of
 * the HTTP session, so the redirect may land on another replica. Only text attributes are kept : the console
 * flashes nothing else.
 */
public class CookieFlashMapManager extends AbstractFlashMapManager {

    public static final String COOKIE = "CONSOLE_FLASH";

    private static final Logger LOG = LoggerFactory.getLogger(CookieFlashMapManager.class);
    private static final int MAX_TEXT = 1000;
    /** Browsers drop cookies over 4096 bytes, name and attributes included. */
    private static final int MAX_COOKIE = 3800;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final TypeReference<List<Stored>> STORED_LIST = new TypeReference<>() {
    };

    private final CookieSigner signer;

    public CookieFlashMapManager(CookieSigner signer) {
        this.signer = signer;
    }

    record Stored(@Nullable String path, Map<String, List<String>> params, long expires, Map<String, String> attributes) {
    }

    @Override
    protected @Nullable List<FlashMap> retrieveFlashMaps(HttpServletRequest request) {
        String value = Cookies.read(request, COOKIE);
        String json = value == null ? null : signer.verify(value);
        if (json == null) {
            return null;
        }
        try {
            List<FlashMap> maps = new ArrayList<>();
            for (Stored stored : JSON.readValue(json, STORED_LIST)) {
                FlashMap map = new FlashMap();
                map.setTargetRequestPath(stored.path());
                map.addTargetRequestParams(new LinkedMultiValueMap<>(stored.params()));
                map.putAll(stored.attributes());
                map.setExpirationTime(stored.expires());
                maps.add(map);
            }
            return maps;
        } catch (JacksonException e) {
            LOG.debug("Unreadable flash cookie : {}", e.getMessage());
            return null;
        }
    }

    @Override
    protected void updateFlashMaps(List<FlashMap> flashMaps, HttpServletRequest request, HttpServletResponse response) {
        List<Stored> stored = new ArrayList<>();
        for (FlashMap map : flashMaps) {
            Map<String, String> attributes = new LinkedHashMap<>();
            map.forEach((key, attribute) -> {
                if (attribute instanceof String text) {
                    attributes.put(key, text.length() > MAX_TEXT ? text.substring(0, MAX_TEXT) + "…" : text);
                }
            });
            stored.add(new Stored(map.getTargetRequestPath(), new LinkedHashMap<>(map.getTargetRequestParams()),
                    map.getExpirationTime(), attributes));
        }
        if (stored.isEmpty()) {
            Cookies.clear(request, response, COOKIE);
            return;
        }
        String value = signer.sign(JSON.writeValueAsString(stored));
        if (value.length() > MAX_COOKIE) {
            // Keep only the latest message rather than lose them all.
            value = signer.sign(JSON.writeValueAsString(stored.subList(stored.size() - 1, stored.size())));
        }
        if (value.length() > MAX_COOKIE) {
            LOG.warn("Flash message too long for a cookie : dropped");
            Cookies.clear(request, response, COOKIE);
            return;
        }
        Cookies.write(request, response, COOKIE, value, null);
    }
}
