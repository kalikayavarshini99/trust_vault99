package com.trustvault.web.ui;

import com.trustvault.common.exception.RegistrationException;
import com.trustvault.identity.LoginAuditHandlers;
import com.trustvault.identity.MfaEnforcementFilter;
import com.trustvault.identity.TotpService;
import com.trustvault.identity.TotpService.VerificationOutcome;
import com.trustvault.identity.VaultPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * Second-factor TOTP challenge routes (/login/2fa and /api/auth/2fa/verify).
 */
@Controller
public class MfaController {

    private final TotpService totpService;

    public MfaController(TotpService totpService) {
        this.totpService = totpService;
    }

    @GetMapping("/login/2fa")
    public String challengePage(
            @AuthenticationPrincipal VaultPrincipal actor,
            HttpServletRequest request,
            Model model) {
        if (actor == null) {
            return "redirect:/login";
        }
        if (!MfaEnforcementFilter.isMfaPending(request)) {
            return "redirect:/";
        }
        if (request.getParameterMap().containsKey("error")) {
            model.addAttribute("errorMessage", "Invalid verification code or recovery code.");
        }
        return "auth/totp-challenge";
    }

    @PostMapping("/login/2fa")
    public String verifyChallengeForm(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("code") String code,
            HttpServletRequest request,
            Model model) {
        if (actor == null) {
            return "redirect:/login";
        }
        try {
            VerificationOutcome outcome = totpService.verifyLoginChallenge(
                    actor,
                    code,
                    LoginAuditHandlers.clientIp(request),
                    request.getHeader("User-Agent"));
            if (!outcome.verified()) {
                model.addAttribute("errorMessage", "Invalid verification code or recovery code.");
                return "auth/totp-challenge";
            }
            completeMfaSession(request);
            return "redirect:/";
        } catch (RegistrationException ex) {
            model.addAttribute("errorMessage", ex.getMessage());
            return "auth/totp-challenge";
        }
    }

    @PostMapping("/api/auth/2fa/verify")
    @ResponseBody
    public ResponseEntity<Map<String, Object>> verifyChallengeApi(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestBody CodeRequest body,
            HttpServletRequest request) {
        if (actor == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Authentication required"));
        }
        try {
            VerificationOutcome outcome = totpService.verifyLoginChallenge(
                    actor,
                    body != null ? body.code() : "",
                    LoginAuditHandlers.clientIp(request),
                    request.getHeader("User-Agent"));
            if (!outcome.verified()) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(Map.of("error", "Invalid verification code or recovery code"));
            }
            completeMfaSession(request);
            return ResponseEntity.ok(Map.of(
                    "verified", true,
                    "usedRecoveryCode", outcome.usedRecoveryCode()));
        } catch (RegistrationException ex) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of("error", ex.getMessage()));
        }
    }

    private static void completeMfaSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.removeAttribute(MfaEnforcementFilter.SESSION_MFA_PENDING);
        }
        request.changeSessionId();
    }

    public record CodeRequest(String code) {
    }
}
