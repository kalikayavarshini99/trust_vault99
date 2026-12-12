package com.trustvault.web.ui;

import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.common.exception.RegistrationException;
import com.trustvault.identity.AccountSettingsService;
import com.trustvault.identity.SessionManagementService;
import com.trustvault.identity.TotpService;
import com.trustvault.identity.TotpService.EnrollmentSetup;
import com.trustvault.identity.VaultPrincipal;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.List;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Authenticated user Profile & Security Settings UI (/settings and /account/photo).
 */
@Controller
public class AccountSettingsController {

    private final AccountSettingsService accountSettingsService;
    private final TotpService totpService;
    private final SessionManagementService sessionManagementService;

    public AccountSettingsController(
            AccountSettingsService accountSettingsService,
            TotpService totpService,
            SessionManagementService sessionManagementService) {
        this.accountSettingsService = accountSettingsService;
        this.totpService = totpService;
        this.sessionManagementService = sessionManagementService;
    }

    @GetMapping("/settings")
    public String settings(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request,
            Model model) {
        HttpSession session = request.getSession(false);
        String currentSessionId = session != null ? session.getId() : null;
        model.addAttribute("activeNav", "settings");
        model.addAttribute("pageTitle", "Profile & Security Settings");
        model.addAttribute("profile", accountSettingsService.getProfile(actor));
        model.addAttribute("loginHistory", accountSettingsService.getLoginHistory(actor));
        model.addAttribute("activeSessions", sessionManagementService.listActiveSessions(actor, currentSessionId));
        return "settings/index";
    }

    @GetMapping("/account/photo")
    @ResponseBody
    public ResponseEntity<byte[]> ownPhoto(@AuthenticationPrincipal VaultPrincipal actor) {
        byte[] bytes = accountSettingsService.loadOwnPhotoBytes(actor);
        if (bytes == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                .cacheControl(CacheControl.noStore())
                .header("X-Content-Type-Options", "nosniff")
                .body(bytes);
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

    @PostMapping("/settings/photo")
    public String updatePhoto(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("photo") MultipartFile photo,
            RedirectAttributes redirectAttributes) {
        try {
            accountSettingsService.updatePhoto(actor, photo);
            redirectAttributes.addFlashAttribute("settingsSuccess", "Profile photo updated.");
        } catch (InvalidUploadException | RegistrationException ex) {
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

    @PostMapping("/settings/privacy")
    public String updatePrivacy(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam(name = "notifySecurityAlerts", defaultValue = "false") boolean securityAlerts,
            @RequestParam(name = "notifyShareEvents", defaultValue = "false") boolean shareEvents,
            @RequestParam(name = "notifyAuditAlerts", defaultValue = "false") boolean auditAlerts,
            RedirectAttributes redirectAttributes) {
        accountSettingsService.updatePrivacyPreferences(actor, securityAlerts, shareEvents, auditAlerts);
        redirectAttributes.addFlashAttribute("settingsSuccess", "Privacy notification preferences saved.");
        return "redirect:/settings";
    }

    @PostMapping("/settings/2fa/setup")
    public String setupTotp(
            @AuthenticationPrincipal VaultPrincipal actor,
            RedirectAttributes redirectAttributes) {
        try {
            EnrollmentSetup setup = totpService.beginEnrollment(actor);
            redirectAttributes.addFlashAttribute("enrollmentSetup", setup);
            redirectAttributes.addFlashAttribute(
                    "settingsSuccess", "Scan the QR code in your authenticator app and enter the 6-digit code to activate.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/2fa/confirm")
    public String confirmTotp(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("code") String code,
            RedirectAttributes redirectAttributes) {
        try {
            List<String> recoveryCodes = totpService.confirmEnrollment(actor, code);
            redirectAttributes.addFlashAttribute("recoveryCodes", recoveryCodes);
            redirectAttributes.addFlashAttribute(
                    "settingsSuccess", "Two-factor authentication is now active. Save your one-time recovery codes.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/2fa/recovery-codes")
    public String regenerateRecoveryCodes(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("currentPassword") String currentPassword,
            @RequestParam("totpCode") String totpCode,
            RedirectAttributes redirectAttributes) {
        try {
            List<String> recoveryCodes = totpService.regenerateRecoveryCodes(actor, currentPassword, totpCode);
            redirectAttributes.addFlashAttribute("recoveryCodes", recoveryCodes);
            redirectAttributes.addFlashAttribute(
                    "settingsSuccess", "New one-time recovery codes generated. Previous codes are invalidated.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/2fa/disable")
    public String disableTotp(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("currentPassword") String currentPassword,
            @RequestParam("secondFactorCode") String secondFactorCode,
            RedirectAttributes redirectAttributes) {
        try {
            totpService.disableTotp(actor, currentPassword, secondFactorCode);
            redirectAttributes.addFlashAttribute("settingsSuccess", "Two-factor authentication has been disabled.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/sessions/{handle}/revoke")
    public String revokeSession(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String handle,
            HttpServletRequest request,
            RedirectAttributes redirectAttributes) {
        try {
            HttpSession session = request.getSession(false);
            sessionManagementService.revokeSession(actor, handle, session != null ? session.getId() : null);
            redirectAttributes.addFlashAttribute("settingsSuccess", "Session revoked.");
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    @PostMapping("/settings/sessions/revoke-others")
    public String revokeOtherSessions(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request,
            RedirectAttributes redirectAttributes) {
        HttpSession session = request.getSession(false);
        int count = sessionManagementService.revokeAllOtherSessions(actor, session != null ? session.getId() : null);
        redirectAttributes.addFlashAttribute("settingsSuccess", "Revoked " + count + " other session(s).");
        return "redirect:/settings";
    }

    @PostMapping("/settings/sessions/revoke-all")
    public String logoutAllDevices(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request) throws ServletException {
        sessionManagementService.revokeAllSessionsForAccount(actor, "logout_all_devices");
        request.logout();
        return "redirect:/login?logout";
    }

    @PostMapping("/settings/delete-account")
    public String deleteAccount(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("currentPassword") String currentPassword,
            @RequestParam(name = "secondFactorCode", defaultValue = "") String secondFactorCode,
            HttpServletRequest request,
            RedirectAttributes redirectAttributes) throws ServletException {
        try {
            accountSettingsService.deleteAccount(actor, currentPassword, secondFactorCode);
            request.logout();
            return "redirect:/login?logout";
        } catch (RegistrationException ex) {
            redirectAttributes.addFlashAttribute("settingsError", ex.getMessage());
            return "redirect:/settings";
        }
    }
}
