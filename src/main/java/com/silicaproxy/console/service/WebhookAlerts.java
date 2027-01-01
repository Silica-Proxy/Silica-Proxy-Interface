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

import com.silicaproxy.console.client.AdminDtos.DeliveryCounts;
import com.silicaproxy.console.client.PrometheusScraper;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Webhook alerts. The events given up come from the proxy's database, the same on every instance ; the others from
 * its metrics : a metric that is absent raises none. Their counters belong to the instance that answered and never
 * go down before it restarts, hence "since startup" in the texts.
 */
final class WebhookAlerts {

    private static final String LINK = "/webhooks";

    private WebhookAlerts() {
    }

    /**
     * @param counts events given up in the last 24 hours, from the proxy's database ; null when unknown : the counters
     *               of the proxy instance that answered are then used
     */
    static List<Alert> from(PrometheusScraper.Snapshot snapshot, @Nullable List<DeliveryCounts> counts) {
        WebhookMetrics metrics = new WebhookMetrics(snapshot);
        List<Alert> alerts = new ArrayList<>();
        if (counts != null) {
            counts.stream().filter(c -> c.failed() > 0)
                    .forEach(c -> alerts.add(Alert.warning(LINK, "alert.webhookFailed", c.endpoint(), c.failed())));
        }
        for (String api : metrics.services()) {
            Long failed = counts == null ? metrics.deliveries(api, "FAILED") : null;
            if (positive(failed)) {
                alerts.add(Alert.warning(LINK, "alert.webhookFailed.instance", api, failed));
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
