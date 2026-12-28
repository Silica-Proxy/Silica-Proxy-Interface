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

package com.silicaproxy.console.web;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * An htmx upgrade may rename its events : console.js would then listen to nothing (no CSRF token, no chart), silently.
 */
class HtmxEventsTest {

    private static final Pattern EVENT = Pattern.compile("'(htmx:[a-zA-Z:]+)'");

    @Test
    void consoleJsOnlyListensToEventsOfTheBundledHtmx() throws IOException {
        String htmx = read("classpath*:/META-INF/resources/webjars/htmx.org/*/dist/htmx.js");
        assertThat(EVENT.matcher(read("classpath*:/static/js/console.js")).results().map((MatchResult m) -> m.group(1)))
                .isNotEmpty()
                .allSatisfy(event -> assertThat(htmx.contains(event)).as("%s exists in the bundled htmx", event).isTrue());
    }

    private static String read(String pattern) throws IOException {
        Resource[] found = new PathMatchingResourcePatternResolver().getResources(pattern);
        assertThat(found).as(pattern).hasSize(1);
        return found[0].getContentAsString(StandardCharsets.UTF_8);
    }
}
