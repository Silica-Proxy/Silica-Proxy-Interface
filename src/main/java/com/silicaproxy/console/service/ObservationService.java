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

import com.silicaproxy.console.client.AdminDtos;
import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.AdminDtos.Count;
import com.silicaproxy.console.client.AdminDtos.DecisionPage;
import com.silicaproxy.console.client.AdminDtos.Outcome;
import com.silicaproxy.console.client.AdminDtos.Summary;
import com.silicaproxy.console.client.AdminDtos.Totals;
import com.silicaproxy.console.client.ProxyAdminClient;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the proxy's observation mode let through : totals, and the versions to purge from the artifact repository before
 * enforcing. The admin API has no aggregate by version : the list is built from the paged decisions, up to a cap.
 */
@Service
public class ObservationService {

    /** Decisions read (per kind) for the screen, and for the CSV export. */
    public static final int SCREEN_DECISIONS = 5000;
    public static final int EXPORT_DECISIONS = 100_000;

    private static final int PAGE = 1000;
    private static final int TOP = 10;
    private static final int MAX_CLIENTS = 5;
    private static final String MALWARE_SOURCE = "PUBLIC_VULN_MALWARE";

    private final ProxyAdminClient admin;

    public ObservationService(ProxyAdminClient admin) {
        this.admin = admin;
    }

    /**
     * A version that was downloaded and that enforcement would refuse. {@code reason} and {@code source} are those of the
     * latest decision (of the latest malware one when there is any).
     *
     * @param clients      some of the clients that downloaded it, {@code clientCount} of them in all
     * @param refusedSince the download was only waiting for a scan (would-429), whose verdict was BLOCKED afterwards
     */
    public record ObservedVersion(String ecosystem, String packageName, String version, String source, @Nullable String reason,
                                  boolean malware, @Nullable String advisoryId, boolean refusedSince, long downloads,
                                  Instant firstSeen, Instant lastSeen, List<String> clients, int clientCount,
                                  @Nullable String url) {
        public ObservedVersion {
            clients = List.copyOf(clients);
        }
    }

    /**
     * Versions to purge, malware first then most downloaded first.
     *
     * @param truncated more decisions than the cap : older versions may be missing
     */
    public record PurgeList(List<ObservedVersion> versions, boolean truncated) {
        public PurgeList {
            versions = List.copyOf(versions);
        }

        public List<ObservedVersion> malware() {
            return versions.stream().filter(ObservedVersion::malware).toList();
        }

        public long refusedSince() {
            return versions.stream().filter(ObservedVersion::refusedSince).count();
        }
    }

    /**
     * The observation screen.
     */
    public record Observation(TimeRange range, Totals totals, List<Count> wouldBlockChecks, List<Count> wouldRetryChecks,
                              List<Count> topPackages, PurgeList purge) {
        public Observation {
            wouldBlockChecks = List.copyOf(wouldBlockChecks);
            wouldRetryChecks = List.copyOf(wouldRetryChecks);
            topPackages = List.copyOf(topPackages);
        }
    }

    public Observation build(TimeRange range, @Nullable String ecosystem) {
        Instant to = Instant.now();
        Instant from = range.from(to);
        Summary summary = admin.summary(from, to, ecosystem, range.bucket(), TOP);
        return new Observation(range, summary.totals(), summary.wouldBlockChecks(), summary.wouldRetryChecks(),
                summary.topWouldBlockPackages() == null ? List.of() : summary.topWouldBlockPackages(),
                purgeList(from, to, ecosystem, summary, SCREEN_DECISIONS));
    }

    /** The purge list alone, with the higher cap of the export. */
    public PurgeList export(TimeRange range, @Nullable String ecosystem) {
        Instant to = Instant.now();
        Instant from = range.from(to);
        return purgeList(from, to, ecosystem, admin.summary(from, to, ecosystem, range.bucket(), 1), EXPORT_DECISIONS);
    }

    PurgeList purgeList(Instant from, Instant to, @Nullable String ecosystem, Summary summary, int cap) {
        Aggregator versions = new Aggregator();
        boolean truncated = false;
        // Only asked for when the summary counts some : an older proxy refuses these verdicts (400).
        if (summary.totals().wouldBlock() > 0) {
            truncated = read(new AuditFilter(from, to, "WOULD_BLOCK", null, ecosystem, null, null, null), cap, versions);
            if (truncated && summary.wouldBlockChecks().stream().anyMatch(c -> MALWARE_SOURCE.equals(c.key()))) {
                // Malware must not be lost behind the cap : read on its own.
                read(new AuditFilter(from, to, "WOULD_BLOCK", MALWARE_SOURCE, ecosystem, null, null, null), cap, versions);
            }
        }
        if (summary.totals().wouldRetry() > 0) {
            truncated |= read(new AuditFilter(from, to, "WOULD_RETRY", null, ecosystem, null, null, null), cap, versions);
        }
        return new PurgeList(versions.sorted(), truncated);
    }

    /** Pages through the decisions, newest first ; returns whether some were left unread. */
    private boolean read(AuditFilter filter, int cap, Aggregator versions) {
        String cursor = null;
        int read = 0;
        do {
            DecisionPage page = admin.decisions(filter, cursor, PAGE);
            page.rowsOrEmpty().forEach(versions::add);
            read += page.rowsOrEmpty().size();
            cursor = page.rowsOrEmpty().isEmpty() ? null : page.nextCursor();
        } while (cursor != null && read < cap);
        return cursor != null;
    }

    /**
     * Groups decisions by package version.
     */
    static final class Aggregator {

        private record Key(String ecosystem, String packageName, String version) {
        }

        private static final class Group {
            private AuditRow shown;
            private long downloads;
            private Instant firstSeen;
            private Instant lastSeen;
            private final Set<String> clients = new LinkedHashSet<>();

            Group(AuditRow row) {
                shown = row;
                firstSeen = row.timestamp();
                lastSeen = row.timestamp();
            }
        }

        private final Map<Key, Group> groups = new LinkedHashMap<>();
        private final Set<Long> malwareRows = new HashSet<>();

        void add(AuditRow row) {
            Outcome outcome = row.outcome();
            // A would-429 is mostly a first download waiting for its scan : it only counts once the scan refused it.
            if (!outcome.observed() || outcome == Outcome.WOULD_RETRY && !"BLOCKED".equals(row.validationVerdict())) {
                return;
            }
            // Malware rows may be read twice (see purgeList).
            if (row.malware() && !malwareRows.add(row.id())) {
                return;
            }
            Group group = groups.computeIfAbsent(new Key(row.ecosystem(), row.packageName(), row.packageVersion()), k -> new Group(row));
            group.downloads++;
            if (row.timestamp().isBefore(group.firstSeen)) {
                group.firstSeen = row.timestamp();
            }
            if (row.timestamp().isAfter(group.lastSeen)) {
                group.lastSeen = row.timestamp();
            }
            if (rank(row) > rank(group.shown) || rank(row) == rank(group.shown) && row.timestamp().isAfter(group.shown.timestamp())) {
                group.shown = row;
            }
            if (!row.client().isEmpty()) {
                group.clients.add(row.client());
            }
        }

        /** The decision that says the most about a version : malware, then a block, then a scan that refused it. */
        private static int rank(AuditRow row) {
            if (row.malware()) {
                return 2;
            }
            return row.outcome() == Outcome.WOULD_BLOCK ? 1 : 0;
        }

        List<ObservedVersion> sorted() {
            List<ObservedVersion> versions = new ArrayList<>();
            groups.forEach((key, group) -> {
                AuditRow row = group.shown;
                versions.add(new ObservedVersion(key.ecosystem(), key.packageName(), key.version(), row.decisionSource(), row.reason(),
                        row.malware(), AdminDtos.malwareId(row.reason()), row.outcome() == Outcome.WOULD_RETRY, group.downloads,
                        group.firstSeen, group.lastSeen, group.clients.stream().limit(MAX_CLIENTS).toList(), group.clients.size(),
                        row.fullUrl()));
            });
            versions.sort(Comparator.comparing(ObservedVersion::malware).reversed()
                    .thenComparing(Comparator.comparingLong(ObservedVersion::downloads).reversed())
                    .thenComparing(ObservedVersion::packageName)
                    .thenComparing(ObservedVersion::version));
            return versions;
        }
    }
}
