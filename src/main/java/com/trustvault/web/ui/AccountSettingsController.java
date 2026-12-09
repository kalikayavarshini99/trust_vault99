package com.trustvault.web.ui;

import com.trustvault.common.exception.RegistrationException;
import com.trustvault.identity.AccountSettingsService;
import com.trustvault.identity.VaultPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Authenticated user profile and password settings UI (/settings).
 */
@Controller
public class AccountSettingsController {

    private final AccountSettingsService accountSettingsService;

    public AccountSettingsController(AccountSettingsService accountSettingsService) {
        this.accountSettingsService = accountSettingsService;
    }

    @GetMapping("/settings")
    public String settings(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        model.addAttribute("activeNav", "settings");
        model.addAttribute("pageTitle", "Account settings");
        model.addAttribute("profile", accountSettingsService.getProfile(actor));
        return "settings/index";
    }

    @PostMapping("/settings/profile")
    public String updateProfile(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("displayName") String displayName,
            RedirectAttributes redirectAttributes) {
        try {
            accountSettingsService.updateDisplayName(actor, displayName);
            redirectAttributes.addFlashAttribute("settingsSuccess", "Display name updated.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/password")
    public String changePassword(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("currentPassword") String currentPassword,
            @RequestParam("newPassword") String newPassword,
            HttpServletRequest request,
            RedirectAttributes redirectAttributes) {
        try {
            accountSettingsService.changePassword(actor, currentPassword, newPassword);
            request.changeSessionId();
            redirectAttributes.addFlashAttribute("settingsSuccess", "Password updated and session rotated.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }
}
