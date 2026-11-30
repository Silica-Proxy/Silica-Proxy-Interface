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

import static org.assertj.core.api.Assertions.assertThat;

class RedirectsTest {

    @Test
    void onlyLocalPathsAreFollowed() {
        assertThat(Redirects.safe("/packages/view?eco=npm", "/")).isEqualTo("/packages/view?eco=npm");
        assertThat(Redirects.safe("//evil.com", "/")).isEqualTo("/");
        assertThat(Redirects.safe("https://evil.com", "/")).isEqualTo("/");
        assertThat(Redirects.safe("/\\evil.com", "/")).isEqualTo("/");
        assertThat(Redirects.safe(null, "/x")).isEqualTo("/x");
    }

    @Test
    void csvCellsAreEscaped() {
        assertThat(DecisionsController.csv("=1+1")).isEqualTo("'=1+1");
        assertThat(DecisionsController.csv("a,\"b\"")).isEqualTo("\"a,\"\"b\"\"\"");
        assertThat(DecisionsController.csv(null)).isEmpty();
    }
}
