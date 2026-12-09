package com.trustvault.identity;

import com.trustvault.common.dto.SignupRequest;
import com.trustvault.common.exception.RegistrationException;
import java.time.Instant;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Manages authenticated account profile views, display name updates, and password changes.
 */
@Service
public class AccountSettingsService {

    private static final Logger log = LoggerFactory.getLogger(AccountSettingsService.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AccountSettingsService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public AccountProfile getProfile(VaultPrincipal actor) {
        User user = userRepository.findByPublicId(actor.publicId())
                .orElseThrow(() -> new RegistrationException("Account not found."));
        return new AccountProfile(
                user.getPublicId(),
                user.getEmail(),
                user.getDisplayName(),
                user.getRole().name(),
                user.getCreatedAt());
    }

    public void updateDisplayName(VaultPrincipal actor, String rawDisplayName) {
        String cleanName = SignupService.sanitizeDisplayName(rawDisplayName);
        if (cleanName.isBlank()) {
            throw new RegistrationException("Display name is required.");
        }
        User user = userRepository.findByPublicId(actor.publicId())
                .orElseThrow(() -> new RegistrationException("Account not found."));
        user.updateDisplayName(cleanName);
        User saved = userRepository.save(user);
        refreshSecurityPrincipal(saved);
    }

    public void changePassword(VaultPrincipal actor, String currentPassword, String newPassword) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new RegistrationException("Current password is required.");
        }
        if (!SignupRequest.isValidPassword(newPassword)) {
            throw new RegistrationException(SignupRequest.PASSWORD_RULE_MESSAGE);
        }
        User user = userRepository.findByPublicId(actor.publicId())
                .orElseThrow(() -> new RegistrationException("Account not found."));
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new RegistrationException("Current password is incorrect.");
        }
        String encodedPassword = Objects.requireNonNull(
                passwordEncoder.encode(newPassword),
                "Password encoding failed");
        user.updatePasswordHash(encodedPassword);
        User saved = userRepository.save(user);
        refreshSecurityPrincipal(saved);
        log.info("Password updated for actor={}", saved.getPublicId());
    }

    public long countUsers() {
        return userRepository.count();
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
            Instant createdAt
    ) {
    }
}
