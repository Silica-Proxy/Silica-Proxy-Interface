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

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every text exists in both languages : a key missing from one bundle shows up as {@code ??key??} on the page.
 */
class MessageBundlesTest {

    @Test
    void englishAndFrenchBundlesHaveTheSameKeys() throws IOException {
        Set<String> english = keys("messages.properties");
        Set<String> french = keys("messages_fr.properties");

        Set<String> missingInFrench = new TreeSet<>(english);
        missingInFrench.removeAll(french);
        Set<String> missingInEnglish = new TreeSet<>(french);
        missingInEnglish.removeAll(english);

        assertThat(missingInFrench).as("keys missing from messages_fr.properties").isEmpty();
        assertThat(missingInEnglish).as("keys missing from messages.properties").isEmpty();
    }

    @Test
    void noBundleHasAnEmptyValue() throws IOException {
        for (String bundle : new String[]{"messages.properties", "messages_fr.properties"}) {
            Properties properties = load(bundle);
            Set<String> empty = new TreeSet<>();
            properties.stringPropertyNames().stream().filter(k -> properties.getProperty(k).isBlank()).forEach(empty::add);
            assertThat(empty).as("empty values in " + bundle).isEmpty();
        }
    }

    private static Set<String> keys(String bundle) throws IOException {
        return new TreeSet<>(load(bundle).stringPropertyNames());
    }

    private static Properties load(String bundle) throws IOException {
        try (InputStream in = MessageBundlesTest.class.getClassLoader().getResourceAsStream(bundle)) {
            assertThat(in).as(bundle + " on the classpath").isNotNull();
            try (Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                Properties properties = new Properties();
                properties.load(reader);
                return properties;
            }
        }
    }
}
