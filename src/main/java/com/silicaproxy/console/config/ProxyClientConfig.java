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

package com.silicaproxy.console.config;

import org.jspecify.annotations.Nullable;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.net.http.HttpClient;

/**
 * Two clients for the proxy API : one carries the AUDIT key (which also opens the READ endpoints), the
 * other the ACTION key, so a read can never trigger an action by mistake.
 */
@Configuration
public class ProxyClientConfig {

    public static final String READ_CLIENT = "proxyReadClient";
    public static final String ACTION_CLIENT = "proxyActionClient";

    @Bean(READ_CLIENT)
    RestClient proxyReadClient(RestClient.Builder builder, ConsoleProperties properties) {
        return build(builder, properties.proxy(), properties.proxy().apiKeyAudit());
    }

    @Bean(ACTION_CLIENT)
    RestClient proxyActionClient(RestClient.Builder builder, ConsoleProperties properties) {
        return build(builder, properties.proxy(), properties.proxy().apiKeyAction());
    }

    private static RestClient build(RestClient.Builder builder, ConsoleProperties.Proxy proxy, @Nullable String apiKey) {
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(proxy.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(proxy.readTimeout());
        RestClient.Builder configured = builder.clone()
                .baseUrl(proxy.baseUrl())
                .requestFactory(factory);
        if (apiKey != null && !apiKey.isBlank()) {
            configured.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey);
        }
        return configured.build();
    }
}
