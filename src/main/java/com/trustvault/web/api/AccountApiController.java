package com.trustvault.web.api;

import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.common.exception.RegistrationException;
import com.trustvault.identity.AccountSettingsService;
import com.trustvault.identity.AccountSettingsService.AccountProfile;
import com.trustvault.identity.LoginHistoryEntry;
import com.trustvault.identity.SessionManagementService;
import com.trustvault.identity.SessionManagementService.SessionInfo;
import com.trustvault.identity.TotpService;
import com.trustvault.identity.TotpService.EnrollmentSetup;
import com.trustvault.identity.VaultPrincipal;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * Authenticated JSON API routes for Profile, TOTP 2FA, active sessions, privacy, and account deletion.
 */
@RestController
@RequestMapping("/api/account")
public class AccountApiController {

    private final AccountSettingsService accountSettingsService;
    private final TotpService totpService;
    private final SessionManagementService sessionManagementService;

    public AccountApiController(
            AccountSettingsService accountSettingsService,
            TotpService totpService,
            SessionManagementService sessionManagementService) {
        this.accountSettingsService = accountSettingsService;
        this.totpService = totpService;
        this.sessionManagementService = sessionManagementService;
    }

    @GetMapping("/profile")
    public AccountProfile profile(@AuthenticationPrincipal VaultPrincipal actor) {
        return accountSettingsService.getProfile(actor);
    }

    @PostMapping("/profile")
    public ResponseEntity<?> updateDisplayName(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody DisplayNameRequest body) {
        try {
            accountSettingsService.updateDisplayName(actor, body != null ? body.displayName() : "");
            return ResponseEntity.ok(accountSettingsService.getProfile(actor));
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/photo")
    public ResponseEntity<?> updatePhoto(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("photo") MultipartFile photo) {
        try {
            accountSettingsService.updatePhoto(actor, photo);
            return ResponseEntity.ok(Map.of("updated", true));
        } catch (InvalidUploadException | RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/password")
    public ResponseEntity<?> changePassword(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody PasswordChangeRequest body,
            HttpServletRequest request) {
        try {
            accountSettingsService.changePassword(
                    actor,
                    body != null ? body.currentPassword() : "",
                    body != null ? body.newPassword() : "");
            request.changeSessionId();
            return ResponseEntity.ok(Map.of("updated", true));
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/privacy")
    public ResponseEntity<AccountProfile> updatePrivacy(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody PrivacyRequest body) {
        accountSettingsService.updatePrivacyPreferences(
                actor,
                body != null && body.notifySecurityAlerts(),
                body != null && body.notifyShareEvents(),
                body != null && body.notifyAuditAlerts());
        return ResponseEntity.ok(accountSettingsService.getProfile(actor));
    }

    @PostMapping("/2fa/setup")
    public ResponseEntity<?> setupTotp(@AuthenticationPrincipal VaultPrincipal actor) {
        try {
            EnrollmentSetup setup = totpService.beginEnrollment(actor);
            return ResponseEntity.ok(setup);
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/2fa/confirm")
    public ResponseEntity<?> confirmTotp(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody CodeOnlyRequest body) {
        try {
            List<String> recoveryCodes = totpService.confirmEnrollment(actor, body != null ? body.code() : "");
            return ResponseEntity.ok(Map.of("totpEnabled", true, "recoveryCodes", recoveryCodes));
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/2fa/recovery-codes")
    public ResponseEntity<?> regenerateRecoveryCodes(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody ReauthCodeRequest body) {
        try {
            List<String> recoveryCodes = totpService.regenerateRecoveryCodes(
                    actor,
                    body != null ? body.currentPassword() : "",
                    body != null ? body.code() : "");
            return ResponseEntity.ok(Map.of("recoveryCodes", recoveryCodes));
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/2fa/disable")
    public ResponseEntity<?> disableTotp(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody ReauthCodeRequest body) {
        try {
            totpService.disableTotp(
                    actor,
                    body != null ? body.currentPassword() : "",
                    body != null ? body.code() : "");
            return ResponseEntity.ok(Map.of("totpEnabled", false));
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    @GetMapping("/sessions")
    public List<SessionInfo> listSessions(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return sessionManagementService.listActiveSessions(actor, session != null ? session.getId() : null);
    }

    @DeleteMapping("/sessions/{handle}")
    public ResponseEntity<?> revokeSession(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String handle,
            HttpServletRequest request) {
        try {
            HttpSession session = request.getSession(false);
            sessionManagementService.revokeSession(actor, handle, session != null ? session.getId() : null);
            return ResponseEntity.noContent().build();
        } catch (RegistrationException ex) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/sessions/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAllSessions(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request) throws ServletException {
        int count = sessionManagementService.revokeAllSessionsForAccount(actor, "logout_all_devices_api");
        request.logout();
        return ResponseEntity.ok(Map.of("revoked", count));
    }

    @GetMapping("/login-history")
    public List<LoginHistoryItem> loginHistory(@AuthenticationPrincipal VaultPrincipal actor) {
        return accountSettingsService.getLoginHistory(actor).stream()
                .map(entry -> new LoginHistoryItem(
                        entry.getOutcome(),
                        entry.getDetail(),
                        entry.getIp(),
                        entry.getUserAgent(),
                        entry.getAt()))
                .toList();
    }

    @PostMapping("/delete")
    public ResponseEntity<?> deleteAccount(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody ReauthCodeRequest body,
            HttpServletRequest request) throws ServletException {
        try {
            accountSettingsService.deleteAccount(
                    actor,
                    body != null ? body.currentPassword() : "",
                    body != null ? body.code() : "");
            request.logout();
            return ResponseEntity.noContent().build();
        } catch (RegistrationException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    public record DisplayNameRequest(String displayName) {
    }

    public record PasswordChangeRequest(String currentPassword, String newPassword) {
    }

    public record PrivacyRequest(boolean notifySecurityAlerts, boolean notifyShareEvents, boolean notifyAuditAlerts) {
    }

    public record CodeOnlyRequest(String code) {
    }

    public record ReauthCodeRequest(String currentPassword, String code) {
    }

    public record LoginHistoryItem(String outcome, String detail, String ip, String userAgent, Instant at) {
    }
}
