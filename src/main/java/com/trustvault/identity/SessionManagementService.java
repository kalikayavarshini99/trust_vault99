package com.trustvault.identity;

import com.trustvault.common.exception.RegistrationException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;

/**
 * Lists and revokes server-side MongoDB Spring Sessions for the authenticated account.
 * Exposes opaque SHA-256 session handles rather than raw session identifiers.
 */
@Service
public class SessionManagementService {

    public static final String ATTR_LOGIN_IP = "TV_LOGIN_IP";
    public static final String ATTR_LOGIN_UA = "TV_LOGIN_UA";
    public static final String ATTR_LOGIN_AT = "TV_LOGIN_AT";

    private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;
    private final AuditLedger auditLedger;

    public SessionManagementService(
            FindByIndexNameSessionRepository<? extends Session> sessionRepository,
            AuditLedger auditLedger) {
        this.sessionRepository = sessionRepository;
        this.auditLedger = auditLedger;
    }

    public List<SessionInfo> listActiveSessions(VaultPrincipal actor, String currentRawSessionId) {
        // AUTHZ: Query Spring Session only by the authenticated actor's principalName (email).
        Map<String, ? extends Session> sessions = sessionRepository.findByPrincipalName(actor.email());
        if (sessions == null || sessions.isEmpty()) {
            return List.of();
        }
        return sessions.values().stream()
                .filter(session -> !session.isExpired())
                .map(session -> toSessionInfo(session, currentRawSessionId))
                .sorted(Comparator.comparing(SessionInfo::current).reversed()
                        .thenComparing(SessionInfo::lastAccessedAt, Comparator.nullsLast(Comparator.reverseOrder())))
                .toList();
    }

    public void revokeSession(VaultPrincipal actor, String sessionHandle, String currentRawSessionId) {
        if (sessionHandle == null || sessionHandle.isBlank()) {
            throw new RegistrationException("Invalid session handle.");
        }
        // AUTHZ: Lookup target session strictly inside actor's own sessions by opaque SHA-256 handle
        // so one user can never revoke another user's session.
        Map<String, ? extends Session> sessions = sessionRepository.findByPrincipalName(actor.email());
        Session target = sessions.values().stream()
                .filter(s -> hashHandle(s.getId()).equals(sessionHandle.trim()))
                .findFirst()
                .orElseThrow(() -> new RegistrationException("Session not found or already expired."));

        if (target.getId().equals(currentRawSessionId)) {
            throw new RegistrationException("Use Log out to end your current session.");
        }

        sessionRepository.deleteById(target.getId());
        auditLedger.append(new LedgerEntry(
                actor.publicId(),
                actor.email(),
                LedgerAction.SESSION_REVOKED,
                null,
                null,
                null,
                "single_session_handle=" + sessionHandle.trim(),
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
    }

    public int revokeAllOtherSessions(VaultPrincipal actor, String currentRawSessionId) {
        Map<String, ? extends Session> sessions = sessionRepository.findByPrincipalName(actor.email());
        int revoked = 0;
        for (Session s : sessions.values()) {
            if (!s.getId().equals(currentRawSessionId)) {
                sessionRepository.deleteById(s.getId());
                revoked++;
            }
        }
        if (revoked > 0) {
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.SESSION_REVOKED,
                    null,
                    null,
                    null,
                    "revoked_other_sessions=" + revoked,
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        }
        return revoked;
    }

    public int revokeAllSessionsForAccount(VaultPrincipal actor, String reason) {
        Map<String, ? extends Session> sessions = sessionRepository.findByPrincipalName(actor.email());
        int revoked = 0;
        for (Session s : sessions.values()) {
            sessionRepository.deleteById(s.getId());
            revoked++;
        }
        auditLedger.append(new LedgerEntry(
                actor.publicId(),
                actor.email(),
                LedgerAction.SESSION_REVOKED,
                null,
                null,
                null,
                reason + ":" + revoked,
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
        return revoked;
    }

    private SessionInfo toSessionInfo(Session session, String currentRawSessionId) {
        String ip = session.getAttribute(ATTR_LOGIN_IP);
        String ua = session.getAttribute(ATTR_LOGIN_UA);
        Instant created = session.getCreationTime();
        Instant lastAccessed = session.getLastAccessedTime();
        boolean current = currentRawSessionId != null && currentRawSessionId.equals(session.getId());
        return new SessionInfo(
                hashHandle(session.getId()),
                ip != null ? ip : "Unknown IP",
                ua != null ? ua : "Browser / HTTP client",
                created,
                lastAccessed,
                current);
    }

    private static String hashHandle(String sessionId) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sessionId.getBytes(StandardCharsets.UTF_8));
            return "ses_" + HexFormat.of().formatHex(digest).substring(0, 16);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public record SessionInfo(
            String handle,
            String ip,
            String userAgent,
            Instant createdAt,
            Instant lastAccessedAt,
            boolean current
    ) {
    }
}
