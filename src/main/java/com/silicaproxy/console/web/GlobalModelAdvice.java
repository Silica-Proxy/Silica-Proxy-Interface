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

import com.silicaproxy.console.config.ConsoleProperties;
import com.silicaproxy.console.service.StatusService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/**
 * Model shared by every page : top status bar, current user, global ecosystem filter, active menu.
 */
@ControllerAdvice
public class GlobalModelAdvice {

    private final StatusService statusService;
    private final ConsoleProperties properties;

    public GlobalModelAdvice(StatusService statusService, ConsoleProperties properties) {
        this.statusService = statusService;
        this.properties = properties;
    }

    @ModelAttribute
    public void common(Model model, HttpServletRequest request, HttpSession session) {
        String path = request.getRequestURI();
        if (path.startsWith("/login")) {
            return;
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("currentUser", auth == null ? "" : auth.getName());
        model.addAttribute("isOperator", hasRole(auth, "ROLE_OPERATOR"));
        model.addAttribute("globalEcosystem", Ecosystems.selected(session));
        model.addAttribute("ecosystems", Ecosystems.ALL);
        model.addAttribute("currentPath", path);
        model.addAttribute("currentUri", currentUri(request));
        model.addAttribute("grafanaUrl", properties.proxy().grafanaUrl());
        if (!"true".equals(request.getHeader("HX-Request"))) {
            model.addAttribute("status", statusService.current());
        }
    }

    private static String currentUri(HttpServletRequest request) {
        String query = request.getQueryString();
        return request.getRequestURI() + (query == null ? "" : "?" + query);
    }

    private static boolean hasRole(@Nullable Authentication auth, String role) {
        return auth != null && auth.getAuthorities().stream().map(GrantedAuthority::getAuthority).anyMatch(role::equals);
    }
}
