package com.trustvault.identity;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Registered TrustVault account stored in the users collection.
 */
@Document("users")
public class User {

    @Id
    private ObjectId id;
    private String publicId;
    private String email;
    private String passwordHash;
    private String displayName;
    private UserRole role;
    private Instant createdAt;
    private Instant notificationsSeenAt;

    public User() {
    }

    public User(
            String publicId,
            String email,
            String passwordHash,
            String displayName,
            UserRole role,
            Instant createdAt) {
        this.publicId = publicId;
        this.email = email;
        this.passwordHash = passwordHash;
        this.displayName = displayName;
        this.role = role;
        this.createdAt = createdAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getPublicId() {
        return publicId;
    }

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getDisplayName() {
        return displayName;
    }

    public UserRole getRole() {
        return role;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getNotificationsSeenAt() {
        return notificationsSeenAt;
    }

    public void markNotificationsSeen(Instant seenAt) {
        this.notificationsSeenAt = seenAt;
    }

    public void updateDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public void updatePasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }
}
