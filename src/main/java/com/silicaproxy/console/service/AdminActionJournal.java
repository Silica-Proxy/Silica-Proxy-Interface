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

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * Who triggered what from the console. Written to the {@code CONSOLE_AUDIT} logger (the durable trail)
 * and kept in memory for the System page : the console never writes to the proxy's database.
 */
@Component
public class AdminActionJournal {

    private static final Logger AUDIT = LoggerFactory.getLogger("CONSOLE_AUDIT");
    private static final int CAPACITY = 500;

    private final Deque<Entry> entries = new ArrayDeque<>();

    /**
     * One action. {@code action} is a message code (e.g. {@code action.gitopsSync}), shown translated;
     * {@code outcome} is the text shown to the operator who ran it, in their language.
     * {@code success} false when the proxy refused or failed it.
     */
    public record Entry(Instant at, String user, String action, String target, boolean success, String outcome) {
    }

    public void record(String user, String action, String target, boolean success, String outcome) {
        Entry entry = new Entry(Instant.now(), user, action, target, success, outcome);
        AUDIT.info("user={} action={} target={} success={} outcome={}", user, action, target, success, outcome);
        synchronized (entries) {
            entries.addFirst(entry);
            while (entries.size() > CAPACITY) {
                entries.removeLast();
            }
        }
    }

    public List<Entry> recent() {
        synchronized (entries) {
            return new ArrayList<>(entries);
        }
    }
}
