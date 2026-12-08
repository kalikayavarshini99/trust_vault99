package com.trustvault.web.ui;

import com.trustvault.identity.VaultPrincipal;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/**
 * Populates authenticated user identity attributes for the shared sidebar/topbar fragments.
 */
@ControllerAdvice(basePackages = "com.trustvault.web.ui")
public class UiModelAdvice {

    @ModelAttribute
    public void addPrincipalAttributes(@AuthenticationPrincipal VaultPrincipal principal, Model model) {
        if (principal != null) {
            model.addAttribute("currentUserName", principal.displayName());
            model.addAttribute("currentUserEmail", principal.email());
            model.addAttribute("currentUserRole", principal.role().name());
            model.addAttribute("isAdmin", principal.isAdmin());
        }
    }
}
