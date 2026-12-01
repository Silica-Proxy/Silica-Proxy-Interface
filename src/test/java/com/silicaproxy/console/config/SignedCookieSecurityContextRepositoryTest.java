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

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.context.HttpRequestResponseHolder;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class SignedCookieSecurityContextRepositoryTest {

    private static final byte[] SECRET = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    private static UserDetailsService users(String passwordHash) {
        return new InMemoryUserDetailsManager(User.withUsername("operator").password(passwordHash)
                .roles("VIEWER", "OPERATOR").build());
    }

    private static SignedCookieSecurityContextRepository repository(byte[] secret, UserDetailsService users, Instant now) {
        return new SignedCookieSecurityContextRepository(new CookieSigner(secret), users, Duration.ofHours(8),
                Clock.fixed(now, ZoneOffset.UTC));
    }

    private static Cookie login(SignedCookieSecurityContextRepository repository) {
        SecurityContext context = new SecurityContextImpl(
                UsernamePasswordAuthenticationToken.authenticated("operator", null, java.util.List.of()));
        MockHttpServletResponse response = new MockHttpServletResponse();
        repository.saveContext(context, new MockHttpServletRequest(), response);
        Cookie cookie = response.getCookie(SignedCookieSecurityContextRepository.COOKIE);
        assertThat(cookie).isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        return cookie;
    }

    @SuppressWarnings("deprecation")
    private static Authentication load(SignedCookieSecurityContextRepository repository, Cookie cookie) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(cookie);
        return repository.loadContext(new HttpRequestResponseHolder(request, new MockHttpServletResponse())).getAuthentication();
    }

    @Test
    void aLoginIssuedByOneReplicaIsAcceptedByAnotherWithTheSameSecret() {
        Cookie cookie = login(repository(SECRET, users("{noop}pw"), NOW));

        Authentication authentication = load(repository(SECRET, users("{noop}pw"), NOW), cookie);

        assertThat(authentication).isNotNull();
        assertThat(authentication.getName()).isEqualTo("operator");
        assertThat(authentication.getAuthorities()).extracting(Object::toString)
                .containsExactlyInAnyOrder("ROLE_VIEWER", "ROLE_OPERATOR");
    }

    @Test
    void anotherSecretATamperedCookieOrAnExpiredOneIsRejected() {
        Cookie cookie = login(repository(SECRET, users("{noop}pw"), NOW));

        byte[] otherSecret = "another-secret-another-secret-xx".getBytes(StandardCharsets.UTF_8);
        assertThat(load(repository(otherSecret, users("{noop}pw"), NOW), cookie)).isNull();

        String forged = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("9999999999:operator".getBytes(StandardCharsets.UTF_8))
                + cookie.getValue().substring(cookie.getValue().indexOf('.'));
        assertThat(load(repository(SECRET, users("{noop}pw"), NOW), new Cookie(cookie.getName(), forged))).isNull();

        assertThat(load(repository(SECRET, users("{noop}pw"), NOW.plus(Duration.ofHours(9))), cookie)).isNull();
    }

    @Test
    void changingThePasswordOrRemovingTheAccountRevokesTheCookie() {
        Cookie cookie = login(repository(SECRET, users("{noop}pw"), NOW));

        assertThat(load(repository(SECRET, users("{noop}changed"), NOW), cookie)).isNull();
        assertThat(load(repository(SECRET, new InMemoryUserDetailsManager(), NOW), cookie)).isNull();
    }

    @Test
    void loggingOutClearsTheCookie() {
        SignedCookieSecurityContextRepository repository = repository(SECRET, users("{noop}pw"), NOW);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(login(repository));
        MockHttpServletResponse response = new MockHttpServletResponse();

        repository.saveContext(new SecurityContextImpl(), request, response);

        assertThat(response.getCookie(SignedCookieSecurityContextRepository.COOKIE).getMaxAge()).isZero();
    }
}
