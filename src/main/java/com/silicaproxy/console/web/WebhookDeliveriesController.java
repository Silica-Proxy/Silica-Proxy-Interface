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

import com.silicaproxy.console.client.AdminDtos.DeliveryDetail;
import com.silicaproxy.console.client.AdminDtos.DeliveryFilter;
import com.silicaproxy.console.client.AdminDtos.DeliveryPage;
import com.silicaproxy.console.client.AdminDtos.DeliveryRow;
import com.silicaproxy.console.client.ProxyAdminClient;
import com.silicaproxy.console.client.ProxyApiClient;
import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.service.TimeRange;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Journal of the events the proxy sends to the configured APIs, and the way to send again those it gave up.
 */
@Controller
public class WebhookDeliveriesController {

    private static final String PATH = "/webhooks/deliveries";
    private static final int PAGE_SIZE = 50;
    private static final List<String> STATUSES = List.of("PENDING", "SENT", "FAILED");
    private static final List<String> EVENT_TYPES =
            List.of("DANGER_ALREADY_DOWNLOADED", "DANGER_BLOCKED", "RULE_BLOCKED", "UNVERIFIED_BLOCKED");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final ProxyAdminClient admin;
    private final ProxyApiClient api;
    private final ActionRunner actions;

    public WebhookDeliveriesController(ProxyAdminClient admin, ProxyApiClient api, ActionRunner actions) {
        this.admin = admin;
        this.api = api;
        this.actions = actions;
    }

    /**
     * Filters of the page. An unknown status, event type or range is ignored.
     */
    public record Filters(String range, @Nullable String endpoint, @Nullable String status, @Nullable String type) {

        static Filters of(@Nullable String range, @Nullable String endpoint, @Nullable String status, @Nullable String type) {
            return new Filters(TimeRange.parse(range == null ? "" : range, TimeRange.D7).label(),
                    endpoint == null || endpoint.isBlank() ? null : endpoint.strip(),
                    status != null && STATUSES.contains(status) ? status : null,
                    type != null && EVENT_TYPES.contains(type) ? type : null);
        }

        /**
         * URL of the page with these filters.
         */
        public String url() {
            UriComponentsBuilder url = UriComponentsBuilder.fromPath(PATH).queryParam("range", range);
            Optional.ofNullable(status).ifPresent(value -> url.queryParam("status", value));
            Optional.ofNullable(type).ifPresent(value -> url.queryParam("type", value));
            return endpoint == null ? url.toUriString()
                    : url.queryParam("endpoint", "{endpoint}").encode().buildAndExpand(endpoint).toUriString();
        }
    }

    @GetMapping(PATH)
    public String list(@RequestParam(required = false) @Nullable String range,
                       @RequestParam(required = false) @Nullable String endpoint,
                       @RequestParam(required = false) @Nullable String status,
                       @RequestParam(required = false) @Nullable String type,
                       @RequestParam(required = false) @Nullable String before,
                       @RequestHeader(value = "HX-Request", required = false) @Nullable String htmx,
                       Model model) {
        Filters filters = Filters.of(range, endpoint, status, type);
        model.addAttribute("filters", filters);
        model.addAttribute("ranges", TimeRange.values());
        model.addAttribute("statuses", STATUSES);
        model.addAttribute("types", EVENT_TYPES);
        Instant now = Instant.now();
        DeliveryPage page;
        try {
            page = admin.deliveries(new DeliveryFilter(TimeRange.parse(filters.range(), TimeRange.D7).from(now), now,
                    filters.endpoint(), filters.status(), filters.type()), before, PAGE_SIZE);
        } catch (ProxyApiException e) {
            if (!e.endpointUnknown()) {
                throw e;
            }
            model.addAttribute("proxyTooOld", e.status());
            return "webhook-deliveries";
        }
        List<DeliveryRow> rows = page.rowsOrEmpty();
        model.addAttribute("rows", rows);
        model.addAttribute("nextCursor", page.nextCursor());
        model.addAttribute("endpoints", rows.stream().map(DeliveryRow::endpoint).distinct().sorted().toList());
        model.addAttribute("failedEndpoints", rows.stream().filter(DeliveryRow::failed).map(DeliveryRow::endpoint)
                .distinct().sorted().toList());
        return htmx != null && before != null ? "fragments/webhook-deliveries :: rows" : "webhook-deliveries";
    }

    /**
     * Drawer with the payload ; the filters are those of the list, to come back to it after an action.
     */
    @GetMapping(PATH + "/{id}")
    public String detail(@PathVariable long id,
                         @RequestParam(required = false) @Nullable String range,
                         @RequestParam(required = false) @Nullable String endpoint,
                         @RequestParam(required = false) @Nullable String status,
                         @RequestParam(required = false) @Nullable String type,
                         Model model) {
        Optional<DeliveryDetail> detail = admin.delivery(id);
        model.addAttribute("filters", Filters.of(range, endpoint, status, type));
        model.addAttribute("id", id);
        model.addAttribute("delivery", detail.map(DeliveryDetail::delivery).orElse(null));
        model.addAttribute("payload", detail.map(d -> pretty(d.payload())).orElse(null));
        return "fragments/webhook-deliveries :: detail";
    }

    @PostMapping(PATH + "/retry")
    public String retry(@RequestParam String endpoint, @RequestParam(required = false) @Nullable Long id,
                        @RequestParam(required = false) @Nullable String back, RedirectAttributes redirect) {
        actions.run("action.webhookRetry", id == null ? endpoint : endpoint + "#" + id, () -> {
            int requeued = api.retryWebhookDeliveries(endpoint, id).requeued();
            return requeued == 0 ? I18n.t("action.webhookRetry.nothing", endpoint)
                    : I18n.t("action.webhookRetry.done", requeued, endpoint);
        }, redirect);
        return Redirects.to(back, PATH);
    }

    private static String pretty(String payload) {
        try {
            return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(JSON.readTree(payload));
        } catch (JacksonException e) {
            return payload;
        }
    }
}
