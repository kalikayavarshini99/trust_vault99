package com.trustvault.identity;

import com.trustvault.access.SharingService;
import com.trustvault.common.dto.SignupRequest;
import com.trustvault.common.exception.RegistrationException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import com.trustvault.vault.DocumentService;
import com.trustvault.vault.FileStore;
import com.trustvault.vault.UploadInspector;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.bson.types.ObjectId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/**
 * Manages authenticated account profile views, profile photos, privacy preferences,
 * password changes, login history, and re-authenticated account deletion.
 */
@Service
public class AccountSettingsService {

    private static final Logger log = LoggerFactory.getLogger(AccountSettingsService.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLedger auditLedger;
    private final LoginHistoryRepository loginHistoryRepository;
    private final UploadInspector uploadInspector;
    private final FileStore fileStore;
    private final TotpService totpService;
    private final SharingService sharingService;
    private final DocumentService documentService;
    private final SessionManagementService sessionManagementService;

    public AccountSettingsService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AuditLedger auditLedger,
            LoginHistoryRepository loginHistoryRepository,
            UploadInspector uploadInspector,
            FileStore fileStore,
            TotpService totpService,
            SharingService sharingService,
            DocumentService documentService,
            SessionManagementService sessionManagementService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLedger = auditLedger;
        this.loginHistoryRepository = loginHistoryRepository;
        this.uploadInspector = uploadInspector;
        this.fileStore = fileStore;
        this.totpService = totpService;
        this.sharingService = sharingService;
        this.documentService = documentService;
        this.sessionManagementService = sessionManagementService;
    }

    public AccountProfile getProfile(VaultPrincipal actor) {
        User user = loadUser(actor.publicId());
        return new AccountProfile(
                user.getPublicId(),
                user.getEmail(),
                user.getDisplayName(),
                user.getRole().name(),
                user.getCreatedAt(),
                user.getLastLoginAt(),
                user.getPhotoGridFsId() != null,
                user.isTotpEnabled(),
                user.recoveryCodeCount(),
                user.isNotifySecurityAlerts(),
                user.isNotifyShareEvents(),
                user.isNotifyAuditAlerts());
    }

    public List<LoginHistoryEntry> getLoginHistory(VaultPrincipal actor) {
        return loginHistoryRepository.findTop20ByUserIdOrderByAtDesc(actor.publicId());
    }

    public void updateDisplayName(VaultPrincipal actor, String rawDisplayName) {
        String cleanName = SignupService.sanitizeDisplayName(rawDisplayName);
        if (cleanName.isBlank()) {
            throw new RegistrationException("Display name is required.");
        }
        User user = loadUser(actor.publicId());
        user.updateDisplayName(cleanName);
        User saved = userRepository.save(user);
        refreshSecurityPrincipal(saved);
        auditLedger.append(new LedgerEntry(
                saved.getPublicId(),
                saved.getEmail(),
                LedgerAction.PROFILE_UPDATED,
                null,
                null,
                null,
                "display_name_updated",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
    }

    public void updatePhoto(VaultPrincipal actor, MultipartFile photoFile) {
        UploadInspector.InspectedUpload cleanPhoto = uploadInspector.inspectAvatarPhoto(photoFile);
        User user = loadUser(actor.publicId());
        ObjectId previousGridFsId = user.getPhotoGridFsId();
        ObjectId storedId = fileStore.store(cleanPhoto.bytes(), "avatar_" + user.getPublicId() + ".png", "image/png");
        try {
            user.updatePhoto(storedId, "image/png");
            userRepository.save(user);
            auditLedger.append(new LedgerEntry(
                    user.getPublicId(),
                    user.getEmail(),
                    LedgerAction.PROFILE_UPDATED,
                    null,
                    null,
                    null,
                    "photo_updated",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        } catch (RuntimeException ex) {
            fileStore.delete(storedId);
            throw ex;
        }
        if (previousGridFsId != null) {
            fileStore.delete(previousGridFsId);
        }
    }

    public byte[] loadOwnPhotoBytes(VaultPrincipal actor) {
        User user = loadUser(actor.publicId());
        if (user.getPhotoGridFsId() == null) {
            return null;
        }
        try (InputStream in = fileStore.openStream(user.getPhotoGridFsId())) {
            return in.readAllBytes();
        } catch (IOException ex) {
            return null;
        }
    }

    public void updatePrivacyPreferences(
            VaultPrincipal actor,
            boolean securityAlerts,
            boolean shareEvents,
            boolean auditAlerts) {
        User user = loadUser(actor.publicId());
        user.updatePrivacyPreferences(securityAlerts, shareEvents, auditAlerts);
        userRepository.save(user);
        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.PROFILE_UPDATED,
                null,
                null,
                null,
                "privacy_preferences",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
    }

    public void changePassword(VaultPrincipal actor, String currentPassword, String newPassword) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new RegistrationException("Current password is required.");
        }
        if (!SignupRequest.isValidPassword(newPassword)) {
            throw new RegistrationException(SignupRequest.PASSWORD_RULE_MESSAGE);
        }
        User user = loadUser(actor.publicId());
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new RegistrationException("Current password is incorrect.");
        }
        String encodedPassword = Objects.requireNonNull(
                passwordEncoder.encode(newPassword),
                "Password encoding failed");
        user.updatePasswordHash(encodedPassword);
        User saved = userRepository.save(user);
        refreshSecurityPrincipal(saved);
        auditLedger.append(new LedgerEntry(
                saved.getPublicId(),
                saved.getEmail(),
                LedgerAction.PASSWORD_CHANGED,
                null,
                null,
                null,
                "password_changed",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
        log.info("Password updated for actor={}", saved.getPublicId());
    }

    /**
     * Permanently deletes the authenticated user's account after password verification
     * and (if enabled) second-factor verification.
     */
    public void deleteAccount(VaultPrincipal actor, String currentPassword, String secondFactorCode) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new RegistrationException("Current password is required to delete your account.");
        }
        // AUTHZ: Only the authenticated non-ADMIN account owner after re-verifying password
        // (and second factor when TOTP 2FA is active) may self-delete their account.
        User user = loadUser(actor.publicId());
        if (user.getRole() == UserRole.ADMIN) {
            throw new RegistrationException("Administrator accounts cannot be self-deleted.");
        }
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new RegistrationException("Current password is incorrect.");
        }
        if (user.isTotpEnabled()) {
            totpService.requireSecondFactorForSensitiveAction(user, secondFactorCode, true);
        }

        ObjectId photoGridFsId = user.getPhotoGridFsId();
        sharingService.revokeAllInvolvingAccount(user.getPublicId());
        documentService.purgeAllOwnedByAccount(user.getPublicId());
        loginHistoryRepository.deleteByUserId(user.getPublicId());
        sessionManagementService.revokeAllSessionsForAccount(actor, "account_deleted");

        userRepository.delete(user);
        if (photoGridFsId != null) {
            fileStore.delete(photoGridFsId);
        }

        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.ACCOUNT_DELETED,
                null,
                null,
                user.getPublicId(),
                "self_deleted",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
    }

    public long countUsers() {
        return userRepository.count();
    }

    private User loadUser(String publicId) {
        return userRepository.findByPublicId(publicId)
                .orElseThrow(() -> new RegistrationException("Account not found."));
    }

    private static void refreshSecurityPrincipal(User saved) {
        VaultPrincipal updated = new VaultPrincipal(saved);
        updated.eraseCredentials();
        UsernamePasswordAuthenticationToken auth =
                new UsernamePasswordAuthenticationToken(updated, null, updated.getAuthorities());
        SecurityContextHolder.getContext().setAuthentication(auth);
    }

    public record AccountProfile(
            String publicId,
            String email,
            String displayName,
            String role,
            Instant createdAt,
            Instant lastLoginAt,
            boolean hasPhoto,
            boolean totpEnabled,
            int remainingRecoveryCodes,
            boolean notifySecurityAlerts,
            boolean notifyShareEvents,
            boolean notifyAuditAlerts
    ) {
    }
}
