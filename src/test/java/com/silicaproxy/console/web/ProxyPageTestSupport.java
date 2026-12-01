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

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.silicaproxy.console.ProxyStubs;
import com.silicaproxy.console.service.StatusService;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Page tests against a WireMock that plays the proxy. The server is shared by every subclass, so they also share
 * one Spring context ; each test starts from {@link ProxyStubs} and replaces only the answers it needs.
 */
@SpringBootTest
abstract class ProxyPageTestSupport {

    static final WireMockServer PROXY = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());

    static {
        PROXY.start();
        Runtime.getRuntime().addShutdownHook(new Thread(PROXY::stop));
    }

    @DynamicPropertySource
    static void proxyUrl(DynamicPropertyRegistry registry) {
        registry.add("console.proxy.base-url", () -> "http://localhost:" + PROXY.port());
    }

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private StatusService statusService;

    MockMvc mvc;

    @BeforeEach
    void resetProxy() {
        PROXY.resetAll();
        ProxyStubs.install(PROXY);
        statusService.invalidate();
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    /** Renders {@code request} for a viewer in {@code language} and parses the HTML. */
    Document render(MockHttpServletRequestBuilder request, String language) throws Exception {
        String html = mvc.perform(request.header("Accept-Language", language).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        return Jsoup.parse(html);
    }
}
