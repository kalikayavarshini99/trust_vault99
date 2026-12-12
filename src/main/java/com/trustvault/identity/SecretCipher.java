package com.trustvault.identity;

import com.trustvault.config.VaultProperties;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Authenticated AES-256-GCM encryption for TOTP secrets stored at rest in MongoDB.
 */
@Component
public class SecretCipher {

    private static final Logger log = LoggerFactory.getLogger(SecretCipher.class);
    private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int AES_KEY_BYTES = 32;
    private static final byte[] HKDF_CONTEXT = "trustvault-totp-secret-aes256-gcm-v1".getBytes(StandardCharsets.UTF_8);

    private final SecretKey key;
    private final SecureRandom secureRandom = new SecureRandom();

    public SecretCipher(VaultProperties properties, Environment environment) {
        this.key = resolveKey(properties, environment);
    }

    public String encrypt(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) {
            throw new IllegalArgumentException("Cannot encrypt empty secret.");
        }
        try {
            byte[] iv = new byte[IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            ByteBuffer combined = ByteBuffer.allocate(IV_BYTES + ciphertext.length);
            combined.put(iv);
            combined.put(ciphertext);
            return Base64.getEncoder().encodeToString(combined.array());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to encrypt sensitive secret.", ex);
        }
    }

    public String decrypt(String encodedPayload) {
        if (encodedPayload == null || encodedPayload.isBlank()) {
            throw new IllegalStateException("Missing encrypted secret.");
        }
        try {
            byte[] combined = Base64.getDecoder().decode(encodedPayload);
            if (combined.length <= IV_BYTES + 16) {
                throw new IllegalStateException("Corrupted encrypted secret payload.");
            }
            byte[] iv = Arrays.copyOfRange(combined, 0, IV_BYTES);
            byte[] ciphertext = Arrays.copyOfRange(combined, IV_BYTES, combined.length);
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new IllegalStateException("Failed to decrypt stored secret.", ex);
        }
    }

    private static SecretKey resolveKey(VaultProperties properties, Environment environment) {
        String rawTotpKey = properties.getTotpEncryptionKey();
        if (rawTotpKey != null && !rawTotpKey.isBlank()) {
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(rawTotpKey.trim().getBytes(StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ex) {
                throw new IllegalStateException("TV_TOTP_ENCRYPTION_KEY must be valid Base64.", ex);
            }
            if (decoded.length < AES_KEY_BYTES) {
                throw new IllegalStateException("TV_TOTP_ENCRYPTION_KEY must decode to at least 32 bytes.");
            }
            return new SecretKeySpec(Arrays.copyOf(decoded, AES_KEY_BYTES), "AES");
        }

        byte[] ledgerKey = properties.decodedLedgerKey();
        if (ledgerKey.length >= AES_KEY_BYTES) {
            if (environment.acceptsProfiles(Profiles.of("prod"))) {
                log.warn("TV_TOTP_ENCRYPTION_KEY not set; using domain-separated HKDF key derived from TV_LEDGER_KEY.");
            }
            return new SecretKeySpec(hmacSha256(ledgerKey, HKDF_CONTEXT), "AES");
        }

        if (environment.acceptsProfiles(Profiles.of("prod"))) {
            throw new IllegalStateException("Production startup aborted: TOTP encryption key unavailable.");
        }
        byte[] devFallback = hmacSha256("trustvault-dev-fallback".getBytes(StandardCharsets.UTF_8), HKDF_CONTEXT);
        return new SecretKeySpec(devFallback, "AES");
    }

    private static byte[] hmacSha256(byte[] keyBytes, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
            return mac.doFinal(message);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }
}
