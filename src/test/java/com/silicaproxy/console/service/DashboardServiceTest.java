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

import com.silicaproxy.console.client.AdminDtos.AuditRow;
import com.silicaproxy.console.service.DashboardService.RetryOutcome;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DashboardServiceTest {

    private static AuditRow row(String pkg, String source, String event, String verdict) {
        return new AuditRow(1, Instant.EPOCH, pkg, "1.0", "npm", source, "BLOCK", null, 0, null, null, null, null,
                event, verdict, "guardian", null);
    }

    @Test
    void classifiesRetriesByTheBestAnswerOfTheirPackage() {
        RetryOutcome outcome = DashboardService.classify(List.of(
                row("a", "EXTERNAL_VALIDATION_PENDING", "CALLBACK", "ALLOWED"),
                row("a", "EXTERNAL_VALIDATION_PENDING", null, null),
                row("b", "EXTERNAL_VALIDATION_PENDING", "CALLBACK", "BLOCKED"),
                row("c", "EXTERNAL_VALIDATION_PENDING", "TIMEOUT", null),
                row("d", "EXTERNAL_VALIDATION_UNAVAILABLE", null, null),
                row("e", "UPSTREAM_THROTTLED", null, null)), false);

        assertThat(outcome).isEqualTo(new RetryOutcome(2, 1, 1, 1, 1, false));
    }
}
