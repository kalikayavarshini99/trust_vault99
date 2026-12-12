package com.trustvault.identity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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

    private ObjectId photoGridFsId;
    private String photoContentType;
    private Instant lastLoginAt;

    private boolean totpEnabled;
    private String totpSecretEncrypted;
    private String totpPendingSecretEncrypted;
    private long totpLastUsedStep = -1L;
    private int totpFailedAttempts;
    private Instant totpLockedUntil;
    private List<String> recoveryCodeHashes = new ArrayList<>();

    private Boolean notifySecurityAlerts;
    private Boolean notifyShareEvents;
    private Boolean notifyAuditAlerts;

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
        this.notifySecurityAlerts = Boolean.TRUE;
        this.notifyShareEvents = Boolean.TRUE;
        this.notifyAuditAlerts = Boolean.TRUE;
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

    public ObjectId getPhotoGridFsId() {
        return photoGridFsId;
    }

    public String getPhotoContentType() {
        return photoContentType;
    }

    public Instant getLastLoginAt() {
        return lastLoginAt;
    }

    public boolean isTotpEnabled() {
        return totpEnabled;
    }

    public String getTotpSecretEncrypted() {
        return totpSecretEncrypted;
    }

    public String getTotpPendingSecretEncrypted() {
        return totpPendingSecretEncrypted;
    }

    public long getTotpLastUsedStep() {
        return totpLastUsedStep;
    }

    public int getTotpFailedAttempts() {
        return totpFailedAttempts;
    }

    public Instant getTotpLockedUntil() {
        return totpLockedUntil;
    }

    public List<String> getRecoveryCodeHashes() {
        return recoveryCodeHashes == null ? List.of() : List.copyOf(recoveryCodeHashes);
    }

    public int recoveryCodeCount() {
        return recoveryCodeHashes == null ? 0 : recoveryCodeHashes.size();
    }

    public boolean isNotifySecurityAlerts() {
        return notifySecurityAlerts == null || notifySecurityAlerts;
    }

    public boolean isNotifyShareEvents() {
        return notifyShareEvents == null || notifyShareEvents;
    }

    public boolean isNotifyAuditAlerts() {
        return notifyAuditAlerts == null || notifyAuditAlerts;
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

    public void updatePhoto(ObjectId photoGridFsId, String photoContentType) {
        this.photoGridFsId = photoGridFsId;
        this.photoContentType = photoContentType;
    }

    public void recordLastLoginAt(Instant lastLoginAt) {
        this.lastLoginAt = lastLoginAt;
    }

    public void stageTotpSecret(String encryptedPendingSecret) {
        this.totpPendingSecretEncrypted = encryptedPendingSecret;
    }

    public void enableTotp(String encryptedSecret, long initialUsedStep, List<String> hashedRecoveryCodes) {
        this.totpEnabled = true;
        this.totpSecretEncrypted = encryptedSecret;
        this.totpPendingSecretEncrypted = null;
        this.totpLastUsedStep = initialUsedStep;
        this.totpFailedAttempts = 0;
        this.totpLockedUntil = null;
        this.recoveryCodeHashes = new ArrayList<>(hashedRecoveryCodes);
    }

    public void recordTotpVerifiedStep(long step) {
        this.totpLastUsedStep = Math.max(this.totpLastUsedStep, step);
        this.totpFailedAttempts = 0;
        this.totpLockedUntil = null;
    }

    public void recordTotpFailure(int maxFailures, Instant lockUntilIfReached) {
        this.totpFailedAttempts++;
        if (this.totpFailedAttempts >= maxFailures) {
            this.totpLockedUntil = lockUntilIfReached;
        }
    }

    public void resetTotpFailures() {
        this.totpFailedAttempts = 0;
        this.totpLockedUntil = null;
    }

    public void replaceRecoveryCodeHashes(List<String> newHashes) {
        this.recoveryCodeHashes = new ArrayList<>(newHashes);
    }

    public void disableTotp() {
        this.totpEnabled = false;
        this.totpSecretEncrypted = null;
        this.totpPendingSecretEncrypted = null;
        this.totpLastUsedStep = -1L;
        this.totpFailedAttempts = 0;
        this.totpLockedUntil = null;
        this.recoveryCodeHashes = new ArrayList<>();
    }

    public void updatePrivacyPreferences(boolean securityAlerts, boolean shareEvents, boolean auditAlerts) {
        this.notifySecurityAlerts = securityAlerts;
        this.notifyShareEvents = shareEvents;
        this.notifyAuditAlerts = auditAlerts;
    }
}
