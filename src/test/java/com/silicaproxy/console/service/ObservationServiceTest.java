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

import com.silicaproxy.console.client.AdminDtos.AuditFilter;
import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.client.AdminDtos.Count;
import com.silicaproxy.console.client.AdminDtos.DecisionPage;
import com.silicaproxy.console.client.AdminDtos.Summary;
import com.silicaproxy.console.client.AdminDtos.Totals;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.service.ObservationService.ObservedVersion;
import com.silicaproxy.console.service.ObservationService.PurgeList;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ObservationServiceTest {

    private static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");
    private static final Instant TO = T0.plusSeconds(3600);

    private final ProxyAdminClient admin = mock();
    private final ObservationService service = new ObservationService(admin);

    @Test
    void decisionsAreGroupedByVersionMalwareFirstThenMostDownloaded() {
        stub("WOULD_BLOCK", null, null, new DecisionPage(List.of(
                row(5, "a", "REGISTRY_QUARANTINE", "newest reason", "c1", null),
                row(4, "b", "COMPANY_POLICY", "rule", "c1", null),
                row(3, "a", "REGISTRY_QUARANTINE", "older reason", "c2", null)), "next"));
        stub("WOULD_BLOCK", null, "next", new DecisionPage(List.of(
                row(2, "evil", "API_CACHE", "MAL-2026-1", "c1", null),
                row(1, "a", "REGISTRY_QUARANTINE", "older reason", "c1", null)), null));

        PurgeList purge = service.purgeList(T0, TO, null, summary(5, 0), 100);

        assertThat(purge.truncated()).isFalse();
        assertThat(purge.versions()).extracting(ObservedVersion::packageName).containsExactly("evil", "a", "b");
        assertThat(purge.malware()).extracting(ObservedVersion::advisoryId).containsExactly("MAL-2026-1");
        ObservedVersion a = purge.versions().get(1);
        assertThat(a.downloads()).isEqualTo(3);
        assertThat(a.reason()).isEqualTo("newest reason");
        assertThat(a.clients()).containsExactly("c1", "c2");
        assertThat(a.firstSeen()).isEqualTo(T0.plusSeconds(1));
        assertThat(a.lastSeen()).isEqualTo(T0.plusSeconds(5));
    }

    @Test
    void behindTheCapTheListIsTruncatedButMalwareIsStillRead() {
        AuditRow recentMalware = row(9, "evil", "PUBLIC_VULN_MALWARE", "MAL-2026-1", "c1", null);
        stub("WOULD_BLOCK", null, null, new DecisionPage(List.of(recentMalware, row(8, "a", "REGISTRY_QUARANTINE", "r", "c1", null)), "next"));
        stub("WOULD_BLOCK", "PUBLIC_VULN_MALWARE", null, new DecisionPage(List.of(recentMalware,
                row(1, "older-evil", "PUBLIC_VULN_MALWARE", "MAL-2026-2", "c1", null)), null));

        PurgeList purge = service.purgeList(T0, TO, null, summary(50, 0, new Count("PUBLIC_VULN_MALWARE", "", 2)), 2);

        assertThat(purge.truncated()).isTrue();
        assertThat(purge.malware()).extracting(ObservedVersion::packageName).containsExactly("evil", "older-evil");
        assertThat(purge.malware().getFirst().downloads()).as("a row read twice counts once").isEqualTo(1);
        verify(admin, never()).decisions(any(), eq("next"), anyInt());
    }

    @Test
    void aDownloadWaitingForAScanIsOnlyListedOnceTheScanRefusedIt() {
        stub("WOULD_RETRY", null, null, new DecisionPage(List.of(
                row(4, "still-pending", "EXTERNAL_VALIDATION_PENDING", "pending", "c1", null),
                row(3, "allowed-since", "EXTERNAL_VALIDATION_PENDING", "pending", "c1", "ALLOWED"),
                row(2, "refused-since", "EXTERNAL_VALIDATION_PENDING", "pending", "c1", "BLOCKED"),
                row(1, "throttled", "UPSTREAM_THROTTLED", "429", "c1", null)), null));

        PurgeList purge = service.purgeList(T0, TO, null, summary(0, 4), 100);

        assertThat(purge.versions()).extracting(ObservedVersion::packageName).containsExactly("refused-since");
        assertThat(purge.refusedSince()).isEqualTo(1);
    }

    @Test
    void anOlderProxyIsNeverAskedForVerdictsItDoesNotKnow() {
        PurgeList purge = service.purgeList(T0, TO, null, summary(0, 0), 100);

        assertThat(purge.versions()).isEmpty();
        assertThat(purge.truncated()).isFalse();
        verify(admin, never()).decisions(any(), any(), anyInt());
    }

    private void stub(String verdict, String source, String cursor, DecisionPage page) {
        when(admin.decisions(argThat((AuditFilter f) -> f != null && verdict.equals(f.verdict())
                && java.util.Objects.equals(source, f.decisionSource())), cursor == null ? isNull() : eq(cursor), anyInt())).thenReturn(page);
    }

    private static Summary summary(long wouldBlock, long wouldRetry, Count... checks) {
        return new Summary(T0, TO, new Totals(100, 0, 0, 0, wouldBlock, wouldRetry, 0, 0), null, null, null, null, List.of(checks), null);
    }

    private static AuditRow row(int id, String pkg, String source, String reason, String client, String scan) {
        return new AuditRow(id, T0.plusSeconds(id), pkg, "1.0", "npm", source, "WOULD_BLOCK", reason, 0, "https://x", null, null, client,
                scan == null ? null : "CALLBACK", scan, "scanner", null);
    }
}
