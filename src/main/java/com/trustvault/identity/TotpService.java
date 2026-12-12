package com.trustvault.identity;

import com.trustvault.common.exception.RegistrationException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import io.nayuki.qrcodegen.QrCode;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * RFC 6238 TOTP two-factor authentication, server-side QR code generation,
 * encrypted secret storage, single-use BCrypt-hashed recovery codes, replay defense,
 * and per-account rate limiting.
 */
@Service
public class TotpService {

    public static final int PERIOD_SECONDS = 30;
    public static final int CODE_DIGITS = 6;
    public static final int ALLOWED_STEP_SKEW = 1;
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final Duration LOCK_DURATION = Duration.ofMinutes(15);
    public static final int RECOVERY_CODE_COUNT = 8;

    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private final UserRepository userRepository;
    private final SecretCipher secretCipher;
    private final PasswordEncoder passwordEncoder;
    private final AuditLedger auditLedger;
    private final LoginHistoryRepository loginHistoryRepository;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public TotpService(
            UserRepository userRepository,
            SecretCipher secretCipher,
            PasswordEncoder passwordEncoder,
            AuditLedger auditLedger,
            LoginHistoryRepository loginHistoryRepository,
            Clock clock) {
        this.userRepository = userRepository;
        this.secretCipher = secretCipher;
        this.passwordEncoder = passwordEncoder;
        this.auditLedger = auditLedger;
        this.loginHistoryRepository = loginHistoryRepository;
        this.clock = clock;
    }

    public EnrollmentSetup beginEnrollment(VaultPrincipal actor) {
        User user = loadUser(actor.publicId());
        if (user.isTotpEnabled()) {
            throw new RegistrationException("Two-factor authentication is already enabled.");
        }
        String base32Secret = generateBase32Secret();
        user.stageTotpSecret(secretCipher.encrypt(base32Secret));
        userRepository.save(user);

        String otpAuthUri = buildOtpAuthUri(user.getEmail(), base32Secret);
        String qrDataUri = renderQrDataUri(otpAuthUri);
        return new EnrollmentSetup(base32Secret, qrDataUri);
    }

    public List<String> confirmEnrollment(VaultPrincipal actor, String code) {
        User user = loadUser(actor.publicId());
        if (user.isTotpEnabled()) {
            throw new RegistrationException("Two-factor authentication is already enabled.");
        }
        if (user.getTotpPendingSecretEncrypted() == null || user.getTotpPendingSecretEncrypted().isBlank()) {
            throw new RegistrationException("Start 2FA setup first before verifying a code.");
        }
        enforceTotpRateLimit(user);

        String base32Secret = secretCipher.decrypt(user.getTotpPendingSecretEncrypted());
        long matchedStep = findMatchingStep(base32Secret, code, -1L);
        if (matchedStep < 0) {
            recordTotpFailure(user, "2fa_enroll_invalid");
            throw new RegistrationException("Invalid verification code. Please check your authenticator app time and try again.");
        }

        List<String> plaintextCodes = generateRecoveryCodes();
        List<String> hashedCodes = hashRecoveryCodes(plaintextCodes);
        user.enableTotp(user.getTotpPendingSecretEncrypted(), matchedStep, hashedCodes);
        userRepository.save(user);

        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.TOTP_ENABLED,
                null,
                null,
                null,
                "totp_enabled",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
        return plaintextCodes;
    }

    public VerificationOutcome verifyLoginChallenge(
            VaultPrincipal actor,
            String codeInput,
            String clientIp,
            String userAgent) {
        User user = loadUser(actor.publicId());
        if (!user.isTotpEnabled()) {
            return new VerificationOutcome(true, false);
        }
        enforceTotpRateLimit(user);

        String cleaned = normalizeCodeInput(codeInput);
        if (isSixDigitCode(cleaned)) {
            String base32Secret = secretCipher.decrypt(user.getTotpSecretEncrypted());
            long matchedStep = findMatchingStep(base32Secret, cleaned, user.getTotpLastUsedStep());
            if (matchedStep >= 0) {
                user.recordTotpVerifiedStep(matchedStep);
                user.recordLastLoginAt(Instant.now(clock));
                userRepository.save(user);
                recordLoginHistory(user, "TOTP_VERIFIED", "totp_login", clientIp, userAgent);
                auditLedger.append(new LedgerEntry(
                        user.getPublicId(),
                        user.getEmail(),
                        LedgerAction.TOTP_VERIFIED,
                        null,
                        null,
                        null,
                        "login_challenge",
                        LedgerOutcome.ALLOWED,
                        clientIp));
                auditLedger.append(new LedgerEntry(
                        user.getPublicId(),
                        user.getEmail(),
                        LedgerAction.LOGIN_SUCCESS,
                        null,
                        null,
                        null,
                        "mfa_form_login",
                        LedgerOutcome.ALLOWED,
                        clientIp));
                return new VerificationOutcome(true, false);
            }
            recordTotpFailure(user, "login_totp_invalid");
            return new VerificationOutcome(false, false);
        }

        if (consumeMatchingRecoveryCode(user, cleaned)) {
            user.resetTotpFailures();
            user.recordLastLoginAt(Instant.now(clock));
            userRepository.save(user);
            recordLoginHistory(user, "RECOVERY_USED", "recovery_code_login", clientIp, userAgent);
            auditLedger.append(new LedgerEntry(
                    user.getPublicId(),
                    user.getEmail(),
                    LedgerAction.RECOVERY_CODE_USED,
                    null,
                    null,
                    null,
                    "remaining=" + user.recoveryCodeCount(),
                    LedgerOutcome.ALLOWED,
                    clientIp));
            auditLedger.append(new LedgerEntry(
                    user.getPublicId(),
                    user.getEmail(),
                    LedgerAction.LOGIN_SUCCESS,
                    null,
                    null,
                    null,
                    "mfa_recovery_login",
                    LedgerOutcome.ALLOWED,
                    clientIp));
            return new VerificationOutcome(true, true);
        }

        recordTotpFailure(user, "login_recovery_or_totp_invalid");
        return new VerificationOutcome(false, false);
    }

    public void requireSecondFactorForSensitiveAction(User user, String codeInput, boolean allowRecovery) {
        if (!user.isTotpEnabled()) {
            return;
        }
        enforceTotpRateLimit(user);
        String cleaned = normalizeCodeInput(codeInput);
        if (isSixDigitCode(cleaned)) {
            String base32Secret = secretCipher.decrypt(user.getTotpSecretEncrypted());
            long matchedStep = findMatchingStep(base32Secret, cleaned, user.getTotpLastUsedStep());
            if (matchedStep >= 0) {
                user.recordTotpVerifiedStep(matchedStep);
                userRepository.save(user);
                return;
            }
            recordTotpFailure(user, "sensitive_action_totp_invalid");
            throw new RegistrationException("Invalid 2FA verification code.");
        }
        if (allowRecovery && consumeMatchingRecoveryCode(user, cleaned)) {
            user.resetTotpFailures();
            userRepository.save(user);
            auditLedger.append(new LedgerEntry(
                    user.getPublicId(),
                    user.getEmail(),
                    LedgerAction.RECOVERY_CODE_USED,
                    null,
                    null,
                    null,
                    "sensitive_action",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return;
        }
        recordTotpFailure(user, "sensitive_action_2fa_invalid");
        throw new RegistrationException("Valid 2FA verification code is required.");
    }

    public List<String> regenerateRecoveryCodes(VaultPrincipal actor, String currentPassword, String totpCode) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new RegistrationException("Current password is required.");
        }
        User user = loadUser(actor.publicId());
        if (!user.isTotpEnabled()) {
            throw new RegistrationException("Two-factor authentication is not enabled.");
        }
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new RegistrationException("Current password is incorrect.");
        }
        requireSecondFactorForSensitiveAction(user, totpCode, false);

        List<String> plaintextCodes = generateRecoveryCodes();
        user.replaceRecoveryCodeHashes(hashRecoveryCodes(plaintextCodes));
        userRepository.save(user);

        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.RECOVERY_CODES_REGENERATED,
                null,
                null,
                null,
                "count=" + plaintextCodes.size(),
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
        return plaintextCodes;
    }

    public void disableTotp(VaultPrincipal actor, String currentPassword, String secondFactorCode) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new RegistrationException("Current password is required.");
        }
        User user = loadUser(actor.publicId());
        if (!user.isTotpEnabled()) {
            throw new RegistrationException("Two-factor authentication is not enabled.");
        }
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new RegistrationException("Current password is incorrect.");
        }
        requireSecondFactorForSensitiveAction(user, secondFactorCode, true);

        user.disableTotp();
        userRepository.save(user);

        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.TOTP_DISABLED,
                null,
                null,
                null,
                "totp_disabled",
                LedgerOutcome.ALLOWED,
                ClientIpResolver.currentIp()));
    }

    public String computeCurrentCodeForSecret(String base32Secret) {
        long step = Math.floorDiv(Instant.now(clock).getEpochSecond(), PERIOD_SECONDS);
        return computeTotpForStep(decodeBase32(base32Secret), step);
    }

    public String decryptSecretForTesting(User user) {
        return secretCipher.decrypt(user.getTotpSecretEncrypted());
    }

    private User loadUser(String publicId) {
        return userRepository.findByPublicId(publicId)
                .orElseThrow(() -> new RegistrationException("Account not found."));
    }

    private void enforceTotpRateLimit(User user) {
        Instant now = Instant.now(clock);
        if (user.getTotpLockedUntil() != null && user.getTotpLockedUntil().isAfter(now)) {
            throw new RegistrationException("Too many invalid 2FA attempts. Please wait 15 minutes and try again.");
        }
        if (user.getTotpLockedUntil() != null && !user.getTotpLockedUntil().isAfter(now)) {
            user.resetTotpFailures();
            userRepository.save(user);
        }
    }

    private void recordTotpFailure(User user, String detail) {
        Instant now = Instant.now(clock);
        user.recordTotpFailure(MAX_FAILED_ATTEMPTS, now.plus(LOCK_DURATION));
        userRepository.save(user);

        String ip = ClientIpResolver.currentIp();
        recordLoginHistory(user, "TOTP_FAILED", detail, ip, null);
        auditLedger.append(new LedgerEntry(
                user.getPublicId(),
                user.getEmail(),
                LedgerAction.TOTP_FAILED,
                null,
                null,
                null,
                detail,
                LedgerOutcome.DENIED,
                ip));
    }

    private void recordLoginHistory(User user, String outcome, String detail, String ip, String userAgent) {
        Instant now = Instant.now(clock);
        loginHistoryRepository.insert(new LoginHistoryEntry(
                user.getPublicId(),
                user.getEmail(),
                outcome,
                detail,
                ip,
                sanitizeUserAgent(userAgent),
                now,
                now.plus(Duration.ofDays(90))));
    }

    public static String sanitizeUserAgent(String ua) {
        if (ua == null || ua.isBlank()) {
            return "Unknown";
        }
        String cleaned = ua.replaceAll("[\\p{Cntrl}]", " ").trim();
        return cleaned.length() > 160 ? cleaned.substring(0, 160) : cleaned;
    }

    private long findMatchingStep(String base32Secret, String candidateCode, long lastUsedStep) {
        String normalized = normalizeCodeInput(candidateCode);
        if (!isSixDigitCode(normalized)) {
            return -1L;
        }
        byte[] secretBytes = decodeBase32(base32Secret);
        long currentStep = Math.floorDiv(Instant.now(clock).getEpochSecond(), PERIOD_SECONDS);
        for (int offset = -ALLOWED_STEP_SKEW; offset <= ALLOWED_STEP_SKEW; offset++) {
            long step = currentStep + offset;
            if (step <= lastUsedStep) {
                continue;
            }
            String expected = computeTotpForStep(secretBytes, step);
            if (MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    normalized.getBytes(StandardCharsets.UTF_8))) {
                return step;
            }
        }
        return -1L;
    }

    private boolean consumeMatchingRecoveryCode(User user, String normalizedInput) {
        if (normalizedInput == null || normalizedInput.isBlank()) {
            return false;
        }
        String canonical = normalizedInput.replace("-", "").toUpperCase(Locale.ROOT);
        if (canonical.length() < 8) {
            return false;
        }
        List<String> currentHashes = new ArrayList<>(user.getRecoveryCodeHashes());
        for (int i = 0; i < currentHashes.size(); i++) {
            if (passwordEncoder.matches(canonical, currentHashes.get(i))) {
                currentHashes.remove(i);
                user.replaceRecoveryCodeHashes(currentHashes);
                return true;
            }
        }
        return false;
    }

    private List<String> generateRecoveryCodes() {
        List<String> codes = new ArrayList<>(RECOVERY_CODE_COUNT);
        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            StringBuilder raw = new StringBuilder(12);
            for (int c = 0; c < 12; c++) {
                raw.append(RECOVERY_ALPHABET.charAt(secureRandom.nextInt(RECOVERY_ALPHABET.length())));
            }
            codes.add(raw.substring(0, 4) + "-" + raw.substring(4, 8) + "-" + raw.substring(8, 12));
        }
        return codes;
    }

    private List<String> hashRecoveryCodes(List<String> formattedCodes) {
        List<String> hashes = new ArrayList<>(formattedCodes.size());
        for (String code : formattedCodes) {
            String canonical = code.replace("-", "").toUpperCase(Locale.ROOT);
            hashes.add(passwordEncoder.encode(canonical));
        }
        return hashes;
    }

    private String generateBase32Secret() {
        byte[] bytes = new byte[20];
        secureRandom.nextBytes(bytes);
        StringBuilder out = new StringBuilder(32);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : bytes) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                bitsLeft -= 5;
                out.append(BASE32_ALPHABET.charAt(index));
            }
        }
        if (bitsLeft > 0) {
            out.append(BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        return out.toString();
    }

    private static byte[] decodeBase32(String secret) {
        String cleaned = secret.replace("=", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < cleaned.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
            if (val < 0) {
                throw new IllegalStateException("Invalid Base32 TOTP secret.");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out.write((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        return out.toByteArray();
    }

    private static String computeTotpForStep(byte[] keyBytes, long step) {
        try {
            byte[] counter = ByteBuffer.allocate(8).putLong(step).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA1"));
            byte[] hash = mac.doFinal(counter);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % 1_000_000;
            return String.format(Locale.ROOT, "%06d", otp);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA1 unavailable", ex);
        }
    }

    private static String buildOtpAuthUri(String email, String base32Secret) {
        String encodedIssuer = URLEncoder.encode("TrustVault", StandardCharsets.UTF_8).replace("+", "%20");
        String encodedAccount = URLEncoder.encode(email, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + encodedIssuer + ":" + encodedAccount
                + "?secret=" + base32Secret
                + "&issuer=" + encodedIssuer
                + "&algorithm=SHA1&digits=6&period=30";
    }

    private static String renderQrDataUri(String otpAuthUri) {
        QrCode qr = QrCode.encodeText(otpAuthUri, QrCode.Ecc.MEDIUM);
        int scale = 6;
        int border = 3;
        int imgSize = (qr.size + border * 2) * scale;
        BufferedImage img = new BufferedImage(imgSize, imgSize, BufferedImage.TYPE_INT_RGB);
        int white = 0xFFFFFF;
        int dark = 0x3D2920;
        int[] rowPixels = new int[imgSize];
        Arrays.fill(rowPixels, white);
        for (int y = 0; y < imgSize; y++) {
            img.setRGB(0, y, imgSize, 1, rowPixels, 0, imgSize);
        }
        for (int y = 0; y < qr.size; y++) {
            for (int x = 0; x < qr.size; x++) {
                int color = qr.getModule(x, y) ? dark : white;
                for (int dy = 0; dy < scale; dy++) {
                    for (int dx = 0; dx < scale; dx++) {
                        img.setRGB((x + border) * scale + dx, (y + border) * scale + dy, color);
                    }
                }
            }
        }
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            ImageIO.write(img, "png", baos);
            return "data:image/png;base64," + Base64.getEncoder().encodeToString(baos.toByteArray());
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to encode QR image", ex);
        }
    }

    private static String normalizeCodeInput(String input) {
        return input == null ? "" : input.trim().replaceAll("\\s+", "");
    }

    private static boolean isSixDigitCode(String cleaned) {
        return cleaned.length() == CODE_DIGITS && cleaned.chars().allMatch(Character::isDigit);
    }

    public record EnrollmentSetup(String manualSecret, String qrDataUri) {
    }

    public record VerificationOutcome(boolean verified, boolean usedRecoveryCode) {
    }
}
