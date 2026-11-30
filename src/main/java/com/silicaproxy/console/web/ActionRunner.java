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

import com.silicaproxy.console.client.ProxyApiException;
import com.silicaproxy.console.service.AdminActionJournal;
import com.silicaproxy.console.service.StatusService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.function.Supplier;

/**
 * Runs an operator action against the proxy, journals it and leaves a flash message for the next page.
 */
@Component
public class ActionRunner {

    private final AdminActionJournal journal;
    private final StatusService statusService;

    public ActionRunner(AdminActionJournal journal, StatusService statusService) {
        this.journal = journal;
        this.statusService = statusService;
    }

    public void run(String action, String target, Supplier<String> call, RedirectAttributes redirect) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String user = auth == null ? "?" : auth.getName();
        try {
            String outcome = call.get();
            journal.record(user, action, target, true, outcome);
            redirect.addFlashAttribute("flashSuccess", outcome);
        } catch (ProxyApiException | IllegalArgumentException e) {
            journal.record(user, action, target, false, e.getMessage());
            redirect.addFlashAttribute("flashError", e.getMessage());
        } finally {
            statusService.invalidate();
        }
    }
}
