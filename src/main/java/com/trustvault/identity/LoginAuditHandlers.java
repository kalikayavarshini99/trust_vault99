package com.trustvault.identity;

import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.stereotype.Component;

/**
 * Form-login and logout handlers that enforce login throttling, stage MFA challenges when
 * TOTP is enabled, record bounded login history, and write single audit ledger events.
 */
@Component
public class LoginAuditHandlers extends SavedRequestAwareAuthenticationSuccessHandler
        implements AuthenticationFailureHandler, LogoutSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(LoginAuditHandlers.class);

    private final LoginThrottle loginThrottle;
    private final AuditLedger auditLedger;
    private final UserRepository userRepository;
    private final LoginHistoryRepository loginHistoryRepository;
    private final Clock clock;

    public LoginAuditHandlers(
            LoginThrottle loginThrottle,
            AuditLedger auditLedger,
            UserRepository userRepository,
            LoginHistoryRepository loginHistoryRepository,
            Clock clock) {
        this.loginThrottle = loginThrottle;
        this.auditLedger = auditLedger;
        this.userRepository = userRepository;
        this.loginHistoryRepository = loginHistoryRepository;
        this.clock = clock;
        setDefaultTargetUrl("/");
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        if (authentication.getPrincipal() instanceof VaultPrincipal principal) {
            String ip = clientIp(request);
            String ua = TotpService.sanitizeUserAgent(request.getHeader("User-Agent"));
            Instant now = Instant.now(clock);

            if (!Boolean.TRUE.equals(request.getAttribute(LoginThrottle.ATTR_NO_THROTTLE_RECORD))) {
                loginThrottle.reset(principal.email(), ip);
            }

            HttpSession session = request.getSession(true);
            session.setAttribute(SessionManagementService.ATTR_LOGIN_IP, ip);
            session.setAttribute(SessionManagementService.ATTR_LOGIN_UA, ua);
            session.setAttribute(SessionManagementService.ATTR_LOGIN_AT, now);

            User freshUser = userRepository.findByPublicId(principal.publicId()).orElse(null);
            if (freshUser != null && freshUser.isTotpEnabled()) {
                session.setAttribute(MfaEnforcementFilter.SESSION_MFA_PENDING, Boolean.TRUE);
                loginHistoryRepository.insert(new LoginHistoryEntry(
                        principal.publicId(),
                        principal.email(),
                        "MFA_CHALLENGE",
                        "password_verified_awaiting_2fa",
                        ip,
                        ua,
                        now,
                        now.plus(Duration.ofDays(90))));
                log.info("Password verified; 2FA challenge required for actor={} ip={}", principal.publicId(), ip);
                response.sendRedirect("/login/2fa");
                return;
            }

            session.removeAttribute(MfaEnforcementFilter.SESSION_MFA_PENDING);
            if (freshUser != null) {
                freshUser.recordLastLoginAt(now);
                userRepository.save(freshUser);
            }
            loginHistoryRepository.insert(new LoginHistoryEntry(
                    principal.publicId(),
                    principal.email(),
                    "SUCCESS",
                    "form_login",
                    ip,
                    ua,
                    now,
                    now.plus(Duration.ofDays(90))));
            auditLedger.append(new LedgerEntry(
                    principal.publicId(),
                    principal.email(),
                    LedgerAction.LOGIN_SUCCESS,
                    null,
                    null,
                    null,
                    "form_login",
                    LedgerOutcome.ALLOWED,
                    ip));
            log.info("Login succeeded for actor={} ip={}", principal.publicId(), ip);
        }
        super.onAuthenticationSuccess(request, response, authentication);
    }

    @Override
    public void onAuthenticationFailure(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception) throws IOException {
        String email = VaultUserDetailsService.normalizeEmail(request.getParameter("email"));
        String ip = clientIp(request);
        String ua = TotpService.sanitizeUserAgent(request.getHeader("User-Agent"));
        Instant now = Instant.now(clock);

        loginThrottle.recordFailure(email, ip);
        String reason = exception instanceof LockedException ? "throttled" : "bad_credentials";
        userRepository.findByEmail(email).ifPresent(user ->
                loginHistoryRepository.insert(new LoginHistoryEntry(
                        user.getPublicId(),
                        email,
                        "FAILURE",
                        reason,
                        ip,
                        ua,
                        now,
                        now.plus(Duration.ofDays(90)))));
        auditLedger.append(new LedgerEntry(
                null,
                email,
                LedgerAction.LOGIN_FAILURE,
                null,
                null,
                null,
                reason,
                LedgerOutcome.DENIED,
                ip));
        log.warn("Login failed for ip={} reason={}", ip, reason);
        response.sendRedirect("/login?error");
    }

    @Override
    public void onLogoutSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException {
        if (authentication != null && authentication.getPrincipal() instanceof VaultPrincipal principal) {
            String ip = clientIp(request);
            auditLedger.append(new LedgerEntry(
                    principal.publicId(),
                    principal.email(),
                    LedgerAction.LOGOUT,
                    null,
                    null,
                    null,
                    "logout",
                    LedgerOutcome.ALLOWED,
                    ip));
            log.info("Logout succeeded for actor={} ip={}", principal.publicId(), ip);
        }
        response.sendRedirect("/login?logout");
    }

    public static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
