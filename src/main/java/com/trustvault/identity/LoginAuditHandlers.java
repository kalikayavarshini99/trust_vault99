package com.trustvault.identity;

import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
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
 * Form-login and logout handlers that enforce login throttling and write exactly one
 * LOGIN_SUCCESS, LOGIN_FAILURE, or LOGOUT ledger event (never ApplicationEvent listeners).
 */
@Component
public class LoginAuditHandlers extends SavedRequestAwareAuthenticationSuccessHandler
        implements AuthenticationFailureHandler, LogoutSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(LoginAuditHandlers.class);

    private final LoginThrottle loginThrottle;
    private final AuditLedger auditLedger;

    public LoginAuditHandlers(LoginThrottle loginThrottle, AuditLedger auditLedger) {
        this.loginThrottle = loginThrottle;
        this.auditLedger = auditLedger;
        setDefaultTargetUrl("/");
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        if (authentication.getPrincipal() instanceof VaultPrincipal principal) {
            String ip = clientIp(request);
            if (!Boolean.TRUE.equals(request.getAttribute(LoginThrottle.ATTR_NO_THROTTLE_RECORD))) {
                loginThrottle.reset(principal.email(), ip);
            }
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
        loginThrottle.recordFailure(email, ip);
        String reason = exception instanceof LockedException ? "throttled" : "bad_credentials";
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
