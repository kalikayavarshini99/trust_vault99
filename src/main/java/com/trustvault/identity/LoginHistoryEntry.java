package com.trustvault.identity;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Bounded per-user authentication event history shown in Profile & Security Settings.
 */
@Document("login_history")
public class LoginHistoryEntry {

    @Id
    private ObjectId id;
    private String userId;
    private String email;
    private String outcome;
    private String detail;
    private String ip;
    private String userAgent;
    private Instant at;
    private Instant expiresAt;

    public LoginHistoryEntry() {
    }

    public LoginHistoryEntry(
            String userId,
            String email,
            String outcome,
            String detail,
            String ip,
            String userAgent,
            Instant at,
            Instant expiresAt) {
        this.userId = userId;
        this.email = email;
        this.outcome = outcome;
        this.detail = detail;
        this.ip = ip;
        this.userAgent = userAgent;
        this.at = at;
        this.expiresAt = expiresAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getUserId() {
        return userId;
    }

    public String getEmail() {
        return email;
    }

    public String getOutcome() {
        return outcome;
    }

    public String getDetail() {
        return detail;
    }

    public String getIp() {
        return ip;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public Instant getAt() {
        return at;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
