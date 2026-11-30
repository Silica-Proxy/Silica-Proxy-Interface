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

import com.silicaproxy.console.client.AdminDtos.AuditRow;

import java.time.Instant;
import java.util.regex.Pattern;

/**
 * Keyset cursors of the admin API's decision listing : {@code <epoch microseconds>_<id>}.
 */
final class Cursors {

    private static final Pattern FORMAT = Pattern.compile("-?\\d{1,19}_\\d{1,19}");

    private Cursors() {
    }

    static String of(AuditRow row) {
        return of(row.timestamp(), row.id());
    }

    static String of(Instant timestamp, long id) {
        return (timestamp.getEpochSecond() * 1_000_000L + timestamp.getNano() / 1000) + "_" + id;
    }

    static boolean isValid(String cursor) {
        return FORMAT.matcher(cursor).matches();
    }
}
