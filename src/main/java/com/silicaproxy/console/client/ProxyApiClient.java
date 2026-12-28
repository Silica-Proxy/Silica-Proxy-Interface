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

package com.silicaproxy.console.client;

import com.silicaproxy.console.config.I18n;
import com.silicaproxy.console.client.ProxyDtos.EvictionResult;
import com.silicaproxy.console.client.ProxyDtos.HealthReport;
import com.silicaproxy.console.client.ProxyDtos.MessageResponse;
import com.silicaproxy.console.client.ProxyDtos.PolicyEvaluationResponse;
import com.silicaproxy.console.client.ProxyDtos.PolicySimulationRequest;
import com.silicaproxy.console.client.ProxyDtos.RetryResult;
import com.silicaproxy.console.client.ProxyDtos.SearchResult;
import com.silicaproxy.console.client.ProxyDtos.SyncStatusResponse;
import com.silicaproxy.console.config.ProxyClientConfig;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriBuilder;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Typed access to the SilicaProxy REST API. Every failure becomes a {@link ProxyApiException}
 * with a message fit for the UI.
 */
@Component
public class ProxyApiClient {

    private final RestClient readClient;
    private final RestClient actionClient;

    public ProxyApiClient(@Qualifier(ProxyClientConfig.READ_CLIENT) RestClient readClient,
                          @Qualifier(ProxyClientConfig.ACTION_CLIENT) RestClient actionClient) {
        this.readClient = readClient;
        this.actionClient = actionClient;
    }

    public HealthReport health() {
        return call(() -> readClient.get().uri("/api/monitoring/health").retrieve().body(HealthReport.class));
    }

    public SyncStatusResponse syncStatus() {
        return call(() -> readClient.get().uri("/api/vulnerabilities/sync/status").retrieve().body(SyncStatusResponse.class));
    }

    public SearchResult searchPackage(String ecosystem, String packageName, @Nullable String version) {
        Map<String, @Nullable String> params = new LinkedHashMap<>();
        params.put("packageName", packageName);
        params.put("ecosystem", ecosystem);
        params.put("version", version);
        return call(() -> readClient.get().uri(b -> withQuery(b, "/api/packages/search", params)).retrieve().body(SearchResult.class));
    }

    public PolicyEvaluationResponse evaluatePolicy(String ecosystem, String packageName, String version) {
        Map<String, @Nullable String> params = Map.of("ecosystem", ecosystem, "packageName", packageName, "version", version);
        return call(() -> readClient.get().uri(b -> withQuery(b, "/api/policies/evaluate", params))
                .retrieve().body(PolicyEvaluationResponse.class));
    }

    public PolicyEvaluationResponse simulatePolicy(PolicySimulationRequest request) {
        return call(() -> readClient.post().uri("/api/policies/simulate")
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .retrieve().body(PolicyEvaluationResponse.class));
    }

    public EvictionResult evictExternalValidation(String ecosystem, String packageName, String version) {
        Map<String, @Nullable String> params = Map.of("ecosystem", ecosystem, "packageName", packageName, "version", version);
        return call(() -> actionClient.delete().uri(b -> withQuery(b, "/api/external-validation/cache", params))
                .retrieve().body(EvictionResult.class));
    }

    /**
     * Sends again the webhook events given up for an API : all of them, or only {@code id}.
     */
    public RetryResult retryWebhookDeliveries(String endpoint, @Nullable Long id) {
        Map<String, @Nullable String> params = new LinkedHashMap<>();
        params.put("endpoint", endpoint);
        params.put("id", id == null ? null : id.toString());
        return call(() -> actionClient.post().uri(b -> withQuery(b, "/api/webhooks/deliveries/retry", params))
                .retrieve().body(RetryResult.class));
    }

    public String forceVulnerabilitySync() {
        return message(call(() -> actionClient.post().uri("/api/vulnerabilities/sync/force").retrieve().body(MessageResponse.class)),
                I18n.t("action.vulnerabilitySync.started"));
    }

    public String forceGitOpsSync() {
        return message(call(() -> actionClient.post().uri("/api/gitops/sync/force").retrieve().body(MessageResponse.class)),
                I18n.t("action.gitopsSync.started"));
    }

    public String caCertificatePem() {
        return call(() -> readClient.get().uri("/api/monitoring/ca-cert").retrieve().body(String.class));
    }

    /**
     * Raw text of an unauthenticated actuator endpoint (Prometheus scrape, configprops...).
     */
    public String actuatorText(String path) {
        return call(() -> readClient.get().uri(path).retrieve().body(String.class));
    }

    /**
     * Query values go through URI variables so they are fully encoded : a {@code +} in a version
     * (1.0.0+build) must not reach the proxy as a space.
     */
    static URI withQuery(UriBuilder builder, String path, Map<String, @Nullable String> params) {
        builder.path(path);
        Map<String, String> values = new LinkedHashMap<>();
        params.forEach((name, value) -> {
            if (value != null && !value.isBlank()) {
                builder.queryParam(name, "{" + name + "}");
                values.put(name, value);
            }
        });
        return builder.build(values);
    }

    private static String message(@Nullable MessageResponse response, String fallback) {
        return response == null || response.message() == null ? fallback : response.message();
    }

    static <T> T call(Supplier<@Nullable T> request) {
        T body;
        try {
            body = request.get();
        } catch (RestClientResponseException e) {
            throw new ProxyApiException(e.getStatusCode().value(), describe(e.getStatusCode(), e.getResponseBodyAsString()));
        } catch (RestClientException e) {
            throw new ProxyApiException(I18n.t("proxy.error.unreachable", rootMessage(e)), e);
        }
        if (body == null) {
            throw new ProxyApiException(204, I18n.t("proxy.error.empty"));
        }
        return body;
    }

    static String describe(HttpStatusCode status, @Nullable String body) {
        String detail = ProxyErrorBodies.extractMessage(body);
        return switch (status.value()) {
            case 401 -> I18n.t("proxy.error.401");
            case 403 -> I18n.t("proxy.error.403");
            case 404 -> detail.isEmpty() ? I18n.t("proxy.error.404") : I18n.t("proxy.error.404.detail", detail);
            case 409 -> detail.isEmpty() ? I18n.t("proxy.error.409") : detail + " (409)";
            case 429 -> I18n.t("proxy.error.429");
            case 503 -> I18n.t("proxy.error.503");
            default -> detail.isEmpty() ? I18n.t("proxy.error.other", String.valueOf(status.value()))
                    : I18n.t("proxy.error.other.detail", String.valueOf(status.value()), detail);
        };
    }

    private static String rootMessage(Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String message = root.getMessage();
        return message == null ? root.getClass().getSimpleName() : message;
    }
}
