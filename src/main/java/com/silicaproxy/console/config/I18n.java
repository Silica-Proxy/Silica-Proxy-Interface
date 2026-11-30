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

import org.springframework.context.i18n.LocaleContext;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * The console's texts ({@code messages*.properties}) and the language of the current request.
 * English is the default; French is used when the browser asks for it ({@code Accept-Language}).
 * Code that runs outside a request (tests, background threads) gets English.
 */
public final class I18n {

    public static final Locale DEFAULT = Locale.ENGLISH;
    public static final List<Locale> SUPPORTED = List.of(Locale.ENGLISH, Locale.FRENCH);

    static final ResourceBundleMessageSource SOURCE = new ResourceBundleMessageSource();

    static {
        SOURCE.setBasename("messages");
        SOURCE.setDefaultEncoding(StandardCharsets.UTF_8.name());
        SOURCE.setFallbackToSystemLocale(false);
        SOURCE.setDefaultLocale(DEFAULT);
        // Every message goes through MessageFormat : the bundles use the typographic apostrophe (’), never a bare quote.
        SOURCE.setAlwaysUseMessageFormat(true);
    }

    private I18n() {
    }

    /**
     * Language of the current request, English when there is none.
     */
    public static Locale locale() {
        LocaleContext context = LocaleContextHolder.getLocaleContext();
        Locale locale = context == null ? null : context.getLocale();
        return locale == null ? DEFAULT : locale;
    }

    /**
     * The text for {@code code} in the current language, {@code args} filling {0}, {1}...
     */
    public static String t(String code, Object... args) {
        return SOURCE.getMessage(code, args, locale());
    }
}
