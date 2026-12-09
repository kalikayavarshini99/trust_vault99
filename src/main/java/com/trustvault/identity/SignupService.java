package com.trustvault.identity;

import com.trustvault.common.dto.SignupRequest;
import com.trustvault.common.exception.RegistrationException;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Handles public user registration. Always creates USER accounts (never ADMIN).
 */
@Service
public class SignupService {

    private static final String GENERIC_SIGNUP_ERROR =
            "Unable to complete registration. Please check your details or sign in.";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLedger auditLedger;
    private final Clock clock;

    public SignupService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AuditLedger auditLedger,
            Clock clock) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLedger = auditLedger;
        this.clock = clock;
    }

    public User register(SignupRequest request, String clientIp) {
        String normalizedEmail = VaultUserDetailsService.normalizeEmail(request.email());
        String cleanName = sanitizeDisplayName(request.displayName());
        if (cleanName.isBlank()) {
            throw new RegistrationException("Display name is required.");
        }
        if (!SignupRequest.isValidPassword(request.password())) {
            throw new RegistrationException(SignupRequest.PASSWORD_RULE_MESSAGE);
        }
        if (userRepository.existsByEmail(normalizedEmail)) {
            throw new RegistrationException(GENERIC_SIGNUP_ERROR);
        }

        String encodedPassword = Objects.requireNonNull(
                passwordEncoder.encode(request.password()),
                "Password encoding failed");
        // AUTHZ: Public signup always assigns UserRole.USER; ADMIN is seeded only via V002_SeedAdmin.
        User user = new User(
                PublicIdGenerator.newUserId(),
                normalizedEmail,
                encodedPassword,
                cleanName,
                UserRole.USER,
                Instant.now(clock));

        try {
            User saved = userRepository.insert(user);
            auditLedger.append(new LedgerEntry(
                    saved.getPublicId(),
                    saved.getEmail(),
                    LedgerAction.USER_REGISTERED,
                    null,
                    null,
                    saved.getPublicId(),
                    "registered",
                    LedgerOutcome.ALLOWED,
                    clientIp));
            return saved;
        } catch (DuplicateKeyException ex) {
            throw new RegistrationException(GENERIC_SIGNUP_ERROR);
        }
    }

    public static String sanitizeDisplayName(String raw) {
        if (raw == null) {
            return "";
        }
        String stripped = raw.replaceAll("[\\p{Cntrl}]", "").trim();
        return stripped.length() > 80 ? stripped.substring(0, 80) : stripped;
    }
}
