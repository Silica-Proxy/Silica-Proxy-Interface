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

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.context.HttpRequestResponseHolder;
import org.springframework.security.web.context.SecurityContextRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Keeps the login in a signed cookie instead of an HTTP session. The cookie carries the username and an expiry;
 * its signature also covers the user's current password hash, so changing a password (or removing the account)
 * from the configuration revokes the cookies already issued. The roles are read from the configuration on every
 * request, never from the cookie.
 */
public class SignedCookieSecurityContextRepository implements SecurityContextRepository {

    public static final String COOKIE = "CONSOLE_AUTH";

    private final CookieSigner signer;
    private final UserDetailsService users;
    private final Duration timeout;
    private final Clock clock;

    public SignedCookieSecurityContextRepository(CookieSigner signer, UserDetailsService users, Duration timeout, Clock clock) {
        this.signer = signer;
        this.users = users;
        this.timeout = timeout;
        this.clock = clock;
    }

    @Override
    @SuppressWarnings("deprecation")
    public SecurityContext loadContext(HttpRequestResponseHolder holder) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        Authentication authentication = authenticate(holder.getRequest());
        if (authentication != null) {
            context.setAuthentication(authentication);
        }
        return context;
    }

    @Override
    public void saveContext(SecurityContext context, HttpServletRequest request, HttpServletResponse response) {
        Authentication authentication = context.getAuthentication();
        if (authentication == null || authentication instanceof AnonymousAuthenticationToken
                || !authentication.isAuthenticated()) {
            if (containsContext(request)) {
                Cookies.clear(request, response, COOKIE);
            }
            return;
        }
        UserDetails user = find(authentication.getName());
        if (user == null) {
            return;
        }
        long expires = clock.instant().plus(timeout).getEpochSecond();
        String value = signer.sign(expires + ":" + user.getUsername(), String.valueOf(user.getPassword()));
        Cookies.write(request, response, COOKIE, value, timeout);
    }

    @Override
    public boolean containsContext(HttpServletRequest request) {
        return Cookies.read(request, COOKIE) != null;
    }

    private @Nullable Authentication authenticate(HttpServletRequest request) {
        String value = Cookies.read(request, COOKIE);
        String payload = value == null ? null : CookieSigner.unverifiedPayload(value);
        int colon = payload == null ? -1 : payload.indexOf(':');
        if (value == null || payload == null || colon <= 0) {
            return null;
        }
        UserDetails user = find(payload.substring(colon + 1));
        if (user == null || !user.isEnabled() || !payload.equals(signer.verify(value, String.valueOf(user.getPassword())))) {
            return null;
        }
        try {
            if (Instant.ofEpochSecond(Long.parseLong(payload.substring(0, colon))).isBefore(clock.instant())) {
                return null;
            }
        } catch (NumberFormatException e) {
            return null;
        }
        return UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities());
    }

    private @Nullable UserDetails find(String username) {
        try {
            return users.loadUserByUsername(username);
        } catch (UsernameNotFoundException e) {
            return null;
        }
    }
}
