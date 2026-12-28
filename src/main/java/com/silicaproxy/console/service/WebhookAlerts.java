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

import com.silicaproxy.console.client.PrometheusScraper;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Webhook alerts, from the proxy's metrics alone : a metric that is absent raises none.
 * The counters never go down before a restart of the proxy, hence "since startup" in the texts.
 */
final class WebhookAlerts {

    private static final String LINK = "/webhooks";

    private WebhookAlerts() {
    }

    static List<Alert> from(PrometheusScraper.Snapshot snapshot) {
        WebhookMetrics metrics = new WebhookMetrics(snapshot);
        List<Alert> alerts = new ArrayList<>();
        for (String api : metrics.services()) {
            Long failed = metrics.deliveries(api, "FAILED");
            if (positive(failed)) {
                alerts.add(Alert.warning(LINK, "alert.webhookFailed", api, failed));
            }
            Long expired = metrics.deliveries(api, "EXPIRED");
            if (positive(expired)) {
                alerts.add(Alert.warning(LINK, "alert.webhookExpired", api, expired));
            }
            Duration age = metrics.oldestAge(api);
            if (age != null && metrics.stuck(api)) {
                alerts.add(stuck(api, age));
            }
        }
        Long removedPending = metrics.pending(WebhookMetrics.REMOVED);
        if (positive(removedPending)) {
            alerts.add(Alert.warning(LINK, "alert.webhookRemoved", removedPending));
        }
        Long removedExpired = metrics.deliveries(WebhookMetrics.REMOVED, "EXPIRED");
        if (positive(removedExpired)) {
            alerts.add(Alert.warning(LINK, "alert.webhookRemovedExpired", removedExpired));
        }
        Long lost = metrics.blocksLost();
        if (positive(lost)) {
            alerts.add(Alert.warning(LINK, "alert.webhookBlocksLost", lost));
        }
        return alerts;
    }

    // One text per unit : alerts are shared by every user, so the duration cannot be written in one language here.
    private static Alert stuck(String api, Duration age) {
        if (age.toHours() < 2) {
            return Alert.warning(LINK, "alert.webhookStuck.minutes", api, age.toMinutes());
        }
        return age.toDays() < 2
                ? Alert.warning(LINK, "alert.webhookStuck.hours", api, age.toHours())
                : Alert.warning(LINK, "alert.webhookStuck.days", api, age.toDays());
    }

    private static boolean positive(@Nullable Long value) {
        return value != null && value > 0;
    }
}
