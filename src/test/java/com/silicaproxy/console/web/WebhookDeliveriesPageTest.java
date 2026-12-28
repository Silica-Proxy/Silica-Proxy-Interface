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

import com.github.tomakehurst.wiremock.client.WireMock;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.absent;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The {@code /webhooks/deliveries} page : the journal, the payload of an event, and sending again. */
@ExtendWith(OutputCaptureExtension.class)
class WebhookDeliveriesPageTest extends ProxyPageTestSupport {

    private static final String LIST = "/api/admin/webhooks/deliveries";
    private static final String RETRY = "/api/webhooks/deliveries/retry";

    private Document renderAsOperator(MockHttpServletRequestBuilder request) throws Exception {
        return org.jsoup.Jsoup.parse(mvc.perform(request.with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    @Test
    void theJournalShowsTheEventsAndSendsItsFiltersWithTheAuditKey() throws Exception {
        Document page = render(get("/webhooks/deliveries").param("status", "FAILED").param("type", "DANGER_BLOCKED")
                .param("endpoint", "purge").param("range", "30d"), "en");

        assertThat(page.select("tbody tr.clickable")).hasSize(3);
        assertThat(page.select("tbody tr.clickable .badge")).extracting(Element::text).containsExactly("Pending", "Given up", "Sent");
        assertThat(page.select("tbody tr:eq(1)").text()).contains("purge", "Danger already downloaded", "10", "HTTP 500");
        assertThat(page.select("#w-status option[selected]").val()).isEqualTo("FAILED");
        assertThat(page.select("nav a.active .label").text()).isEqualTo("Webhook events");
        PROXY.verify(getRequestedFor(urlPathEqualTo(LIST)).withQueryParam("status", equalTo("FAILED"))
                .withQueryParam("eventType", equalTo("DANGER_BLOCKED")).withQueryParam("endpoint", equalTo("purge"))
                .withHeader("Authorization", equalTo("Bearer test-audit-key")));
    }

    @Test
    void theNextPageIsAFragmentThatKeepsTheFilters() throws Exception {
        Document page = render(get("/webhooks/deliveries").param("status", "SENT"), "en");
        assertThat(page.select("button[hx-get]").attr("hx-get")).contains("status=SENT", "before=1700000000000000_11");

        String fragment = mvc.perform(get("/webhooks/deliveries").param("before", "1700000000000000_11").header("HX-Request", "true")
                .with(user("viewer").roles("VIEWER"))).andReturn().getResponse().getContentAsString();

        assertThat(fragment).contains("Given up").doesNotContain("<aside", "<form");
        PROXY.verify(getRequestedFor(urlPathEqualTo(LIST)).withQueryParam("before", equalTo("1700000000000000_11")));
    }

    @Test
    void theDetailShowsThePayloadAndGoesBackToTheFilteredList() throws Exception {
        Document detail = renderAsOperator(get("/webhooks/deliveries/12").param("range", "30d").param("endpoint", "a&b"));

        assertThat(detail.selectFirst("#delivery-payload").wholeText()).contains("\"schemaVersion\" : \"1\"", "evil");
        Element form = detail.selectFirst("form[action=/webhooks/deliveries/retry]");
        assertThat(form.select("[name=id]").val()).isEqualTo("12");
        assertThat(form.select("[name=back]").val()).isEqualTo("/webhooks/deliveries?range=30d&endpoint=a%26b");
        assertThat(form.select("[name=_csrf]")).hasSize(1);
        assertThat(form.attr("data-confirm")).contains("purge");
        assertThat(form.selectFirst("button").hasAttr("disabled")).isFalse();
    }

    @Test
    void anEventAlreadyPurgedSaysSo() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo(LIST + "/99")).willReturn(aResponse().withStatus(404)));

        assertThat(render(get("/webhooks/deliveries/99"), "en").text()).contains("no longer exists");
    }

    @Test
    void aViewerSeesTheButtonsDisabledAndCannotSendAgain() throws Exception {
        for (Document page : new Document[]{render(get("/webhooks/deliveries"), "en"), render(get("/webhooks/deliveries/12"), "en")}) {
            Element button = page.selectFirst("form[action=/webhooks/deliveries/retry] button");
            assertThat(button.hasAttr("disabled")).isTrue();
            assertThat(button.attr("title")).isEqualTo("Operator role required");
        }
        mvc.perform(post("/webhooks/deliveries/retry").param("endpoint", "purge").with(csrf()).with(user("viewer").roles("VIEWER")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/webhooks/deliveries/retry").param("endpoint", "purge").with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(status().isForbidden());
        PROXY.verify(0, postRequestedFor(urlPathEqualTo(RETRY)));
    }

    @Test
    void anOperatorSendsAgainEveryEventOfAnApiWithTheActionKey(CapturedOutput output) throws Exception {
        assertThat(renderAsOperator(get("/webhooks/deliveries")).select("#retry-all form [name=endpoint]"))
                .as("only the APIs with an event given up").extracting(Element::val).containsExactly("purge");

        mvc.perform(post("/webhooks/deliveries/retry").param("endpoint", "purge").param("back", "/webhooks/deliveries?range=30d")
                        .with(csrf()).with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(redirectedUrl("/webhooks/deliveries?range=30d"))
                .andExpect(flash().attribute("flashSuccess", containsString("2 event(s) for “purge”")));

        PROXY.verify(postRequestedFor(urlPathEqualTo(RETRY)).withQueryParam("endpoint", equalTo("purge"))
                .withQueryParam("id", absent()).withHeader("Authorization", equalTo("Bearer test-action-key")));
        assertThat(output).contains("CONSOLE_AUDIT", "user=operator action=action.webhookRetry target=purge success=true");
    }

    @Test
    void oneEventIsSentAgainAndNothingToDoIsSaid() throws Exception {
        PROXY.stubFor(WireMock.post(urlPathEqualTo(RETRY)).willReturn(okJson("{\"endpoint\":\"purge\",\"requeued\":0}")));

        mvc.perform(post("/webhooks/deliveries/retry").param("endpoint", "purge").param("id", "12").with(csrf())
                        .with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(redirectedUrl("/webhooks/deliveries"))
                .andExpect(flash().attribute("flashSuccess", containsString("No event to send again")));

        PROXY.verify(postRequestedFor(urlPathEqualTo(RETRY)).withQueryParam("id", equalTo("12")));
    }

    @Test
    void theRefusalOfTheProxyIsShown() throws Exception {
        PROXY.stubFor(WireMock.post(urlPathEqualTo(RETRY)).willReturn(aResponse().withStatus(409)
                .withHeader("Content-Type", "application/problem+json").withBody("""
                        {"title":"Conflict","status":409,"detail":"Observation mode is on: no webhook event is sent"}""")));

        mvc.perform(post("/webhooks/deliveries/retry").param("endpoint", "purge").with(csrf())
                        .with(user("operator").roles("VIEWER", "OPERATOR")))
                .andExpect(flash().attribute("flashError", containsString("Observation mode is on")));
    }

    /** 404, or 502 : what a SilicaProxy without the endpoint really answers, taking the URL for a download. */
    @ParameterizedTest
    @ValueSource(ints = {404, 502})
    void anOlderProxyGivesAClearMessage(int answer) throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo(LIST)).willReturn(aResponse().withStatus(answer)));

        Document page = render(get("/webhooks/deliveries"), "en");

        assertThat(page.select(".flash.warning").text()).contains("probably too old", "HTTP " + answer);
        assertThat(page.select("main table")).isEmpty();
    }

    @Test
    void anotherFailureStaysAnError() throws Exception {
        PROXY.stubFor(WireMock.get(urlPathEqualTo(LIST)).willReturn(aResponse().withStatus(503)));

        mvc.perform(get("/webhooks/deliveries").with(user("viewer").roles("VIEWER"))).andExpect(status().isBadGateway());
    }
}
