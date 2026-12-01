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

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.savedrequest.CookieRequestCache;
import org.springframework.web.servlet.FlashMapManager;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

/**
 * Form login with the accounts declared under {@code console.users}. Every state-changing request
 * (POST / DELETE) needs the OPERATOR role, except the read-only policy simulation.
 *
 * <p>The console never creates an HTTP session : the login, the CSRF token, the page to return to after login and
 * the flash messages all live in cookies, so the console can run as several replicas behind a load balancer
 * without sticky sessions.
 */
@Configuration
public class SecurityConfig {

    private static final Logger LOG = LoggerFactory.getLogger(SecurityConfig.class);
    private static final int MIN_SECRET_BYTES = 32;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, SignedCookieSecurityContextRepository contexts)
            throws Exception {
        CookieCsrfTokenRepository csrfTokens = new CookieCsrfTokenRepository();
        csrfTokens.setCookieName("CONSOLE_CSRF");
        csrfTokens.setCookieCustomizer(cookie -> cookie.sameSite("Lax"));
        CookieRequestCache savedRequests = new CookieRequestCache();
        savedRequests.setCookieCustomizer(cookie -> cookie.setAttribute("SameSite", "Lax"));

        http.authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/css/**", "/js/**", "/img/**", "/webjars/**", "/favicon.svg",
                                "/actuator/health", "/actuator/health/**", "/error").permitAll()
                        .requestMatchers(HttpMethod.POST, "/policies/simulate", "/policies/impact").hasRole("VIEWER")
                        .requestMatchers(HttpMethod.POST, "/**").hasRole("OPERATOR")
                        .requestMatchers(HttpMethod.DELETE, "/**").hasRole("OPERATOR")
                        .anyRequest().hasRole("VIEWER"))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(context -> context.securityContextRepository(contexts))
                .requestCache(cache -> cache.requestCache(savedRequests))
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens))
                .addFilterAfter(issueCsrfCookie(), CsrfFilter.class)
                .formLogin(form -> form.loginPage("/login").defaultSuccessUrl("/", false).permitAll())
                .logout(logout -> logout.logoutSuccessUrl("/login?logout")
                        .deleteCookies(SignedCookieSecurityContextRepository.COOKIE));
        return http.build();
    }

    /**
     * The CSRF cookie is written when the token is first read, which may be after the page has started to be
     * sent (and its headers with it) : read it up front so the cookie always goes out.
     */
    private static Filter issueCsrfCookie() {
        return (request, response, chain) -> {
            if (request instanceof HttpServletRequest http && "GET".equals(http.getMethod())
                    && request.getAttribute(CsrfToken.class.getName()) instanceof CsrfToken token) {
                token.getToken();
            }
            chain.doFilter(request, response);
        };
    }

    @Bean
    CookieSigner cookieSigner(ConsoleProperties properties) {
        String secret = properties.session().secret();
        if (secret == null || secret.isBlank()) {
            LOG.warn("console.session.secret is not set : using a random secret. Logins do not survive a restart "
                    + "and are not shared between replicas; set the same secret on every replica.");
            byte[] random = new byte[MIN_SECRET_BYTES];
            new SecureRandom().nextBytes(random);
            return new CookieSigner(random);
        }
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("console.session.secret must be at least " + MIN_SECRET_BYTES + " bytes long");
        }
        return new CookieSigner(bytes);
    }

    @Bean
    SignedCookieSecurityContextRepository securityContextRepository(CookieSigner signer, UserDetailsService users,
                                                                   ConsoleProperties properties) {
        return new SignedCookieSecurityContextRepository(signer, users, properties.session().timeout(), Clock.systemUTC());
    }

    /**
     * Replaces Spring's session-backed flash maps (the bean name is the one the DispatcherServlet looks up).
     */
    @Bean(name = "flashMapManager")
    FlashMapManager flashMapManager(CookieSigner signer) {
        return new CookieFlashMapManager(signer);
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        DelegatingPasswordEncoder encoder = (DelegatingPasswordEncoder) PasswordEncoderFactories.createDelegatingPasswordEncoder();
        // A hash pasted without its {id} prefix is taken as bcrypt.
        encoder.setDefaultPasswordEncoderForMatches(new BCryptPasswordEncoder());
        return encoder;
    }

    /**
     * Exposed as a plain {@link UserDetailsService}, not as the {@link InMemoryUserDetailsManager} itself : Spring
     * would otherwise re-encode a password on login, in this replica's memory only, and the login cookie (signed
     * over the password hash) would no longer be accepted by the other replicas.
     */
    @Bean
    UserDetailsService userDetailsService(ConsoleProperties properties) {
        List<UserDetails> users = new ArrayList<>();
        for (ConsoleProperties.User user : properties.users()) {
            String[] roles = user.role() == ConsoleProperties.Role.OPERATOR
                    ? new String[]{"VIEWER", "OPERATOR"}
                    : new String[]{"VIEWER"};
            users.add(User.withUsername(user.username()).password(user.passwordHash()).roles(roles).build());
        }
        if (users.isEmpty()) {
            LOG.warn("No account configured under console.users : nobody can log in to the console");
        }
        InMemoryUserDetailsManager manager = new InMemoryUserDetailsManager(users);
        return manager::loadUserByUsername;
    }
}
