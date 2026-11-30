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

import java.util.List;

/**
 * Something an operator should look at. {@code level} is "danger" or "warning"; {@code link} the console page
 * that explains it. The status holding alerts is shared by every user : the text is kept as a message code
 * and rendered in the reader's language by {@link #message()}.
 */
public record Alert(String level, String code, List<Object> args, String link) {

    public Alert {
        args = List.copyOf(args);
    }

    public static Alert danger(String link, String code, Object... args) {
        return new Alert("danger", code, List.of(args), link);
    }

    public static Alert warning(String link, String code, Object... args) {
        return new Alert("warning", code, List.of(args), link);
    }

    public String message() {
        return I18n.t(code, args.toArray());
    }
}
