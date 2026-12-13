package com.trustvault.identity;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Blocks any authenticated session with pending TOTP verification from accessing protected
 * documents, sharing, settings, or API routes until second-factor verification completes.
 */
public class MfaEnforcementFilter extends OncePerRequestFilter {

    public static final String SESSION_MFA_PENDING = "TV_MFA_PENDING";

    private static final RequestMatcher ALLOWED_WHILE_MFA_PENDING = new OrRequestMatcher(List.of(
            PathPatternRequestMatcher.withDefaults().matcher("/login/2fa"),
            PathPatternRequestMatcher.withDefaults().matcher("/api/auth/2fa/verify"),
            PathPatternRequestMatcher.withDefaults().matcher("/logout"),
            PathPatternRequestMatcher.withDefaults().matcher("/api/csrf"),
            PathPatternRequestMatcher.withDefaults().matcher("/healthz"),
            PathPatternRequestMatcher.withDefaults().matcher("/css/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/js/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/images/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/fonts/**")
    ));

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        // AUTHZ: Authenticated sessions waiting on second-factor verification (TV_MFA_PENDING=true)
        // are denied all document, vault, settings, and API routes until TOTP succeeds.
        if (auth != null
                && auth.isAuthenticated()
                && !(auth instanceof AnonymousAuthenticationToken)
                && isMfaPending(request)
                && !ALLOWED_WHILE_MFA_PENDING.matches(request)) {
            if (isApiRequest(request)) {
                response.setStatus(HttpStatus.FORBIDDEN.value());
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.getWriter().write("{\"error\":\"Two-factor verification required\"}");
                return;
            }
            response.sendRedirect("/login/2fa");
            return;
        }
        filterChain.doFilter(request, response);
    }

    public static boolean isMfaPending(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session != null && Boolean.TRUE.equals(session.getAttribute(SESSION_MFA_PENDING));
    }

    private static boolean isApiRequest(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String accept = request.getHeader("Accept");
        return (uri != null && uri.startsWith("/api/"))
                || (accept != null && accept.contains("application/json") && !accept.contains("text/html"));
    }
}
