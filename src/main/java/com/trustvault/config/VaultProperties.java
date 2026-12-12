package com.trustvault.config;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Typed application configuration bound from environment variables and YAML profiles.
 * Enforces fail-fast startup validation in production so missing or weak secrets abort boot.
 */
@ConfigurationProperties(prefix = "trustvault")
public class VaultProperties {

    private static final int MIN_LEDGER_KEY_BYTES = 32;
    private static final int MIN_ADMIN_PASSWORD_LENGTH = 10;
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private String ledgerKey = "";
    private String totpEncryptionKey = "";
    private AdminProperties admin = new AdminProperties();
    private SessionProperties session = new SessionProperties();
    private UploadProperties upload = new UploadProperties();
    private TrashProperties trash = new TrashProperties();
    private CorsProperties cors = new CorsProperties();
    private LedgerCheckpointProperties ledgerCheckpoint = new LedgerCheckpointProperties();

    public String getLedgerKey() {
        return ledgerKey;
    }

    public void setLedgerKey(String ledgerKey) {
        this.ledgerKey = ledgerKey;
    }

    public String getTotpEncryptionKey() {
        return totpEncryptionKey;
    }

    public void setTotpEncryptionKey(String totpEncryptionKey) {
        this.totpEncryptionKey = totpEncryptionKey;
    }

    public AdminProperties getAdmin() {
        return admin;
    }

    public void setAdmin(AdminProperties admin) {
        this.admin = admin;
    }

    public SessionProperties getSession() {
        return session;
    }

    public void setSession(SessionProperties session) {
        this.session = session;
    }

    public UploadProperties getUpload() {
        return upload;
    }

    public void setUpload(UploadProperties upload) {
        this.upload = upload;
    }

    public TrashProperties getTrash() {
        return trash;
    }

    public void setTrash(TrashProperties trash) {
        this.trash = trash;
    }

    public CorsProperties getCors() {
        return cors;
    }

    public void setCors(CorsProperties cors) {
        this.cors = cors;
    }

    public LedgerCheckpointProperties getLedgerCheckpoint() {
        return ledgerCheckpoint;
    }

    public void setLedgerCheckpoint(LedgerCheckpointProperties ledgerCheckpoint) {
        this.ledgerCheckpoint = ledgerCheckpoint;
    }

    public byte[] decodedLedgerKey() {
        if (ledgerKey == null || ledgerKey.isBlank()) {
            return new byte[0];
        }
        return Base64.getDecoder().decode(ledgerKey.trim());
    }

    public static class AdminProperties {
        private String email = "";
        private String password = "";

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }

    public static class SessionProperties {
        private int idleTimeoutMinutes = 30;
        private String cookieName = "TV_SESSION";
        private boolean secureCookie = false;

        public int getIdleTimeoutMinutes() {
            return idleTimeoutMinutes;
        }

        public void setIdleTimeoutMinutes(int idleTimeoutMinutes) {
            this.idleTimeoutMinutes = idleTimeoutMinutes;
        }

        public String getCookieName() {
            return cookieName;
        }

        public void setCookieName(String cookieName) {
            this.cookieName = cookieName;
        }

        public boolean isSecureCookie() {
            return secureCookie;
        }

        public void setSecureCookie(boolean secureCookie) {
            this.secureCookie = secureCookie;
        }
    }

    public static class UploadProperties {
        private long maxSizeBytes = 10L * 1024L * 1024L;

        public long getMaxSizeBytes() {
            return maxSizeBytes;
        }

        public void setMaxSizeBytes(long maxSizeBytes) {
            this.maxSizeBytes = maxSizeBytes;
        }
    }

    public static class TrashProperties {
        private int retentionDays = 30;

        public int getRetentionDays() {
            return retentionDays;
        }

        public void setRetentionDays(int retentionDays) {
            this.retentionDays = retentionDays <= 0 ? 30 : retentionDays;
        }
    }

    public static class CorsProperties {
        private List<String> allowedOriginPatterns = List.of(
                "https://trust-vault99.onrender.com",
                "http://localhost:*",
                "http://127.0.0.1:*");

        public List<String> getAllowedOriginPatterns() {
            return allowedOriginPatterns;
        }

        public void setAllowedOriginPatterns(List<String> allowedOriginPatterns) {
            this.allowedOriginPatterns = allowedOriginPatterns == null ? List.of() : allowedOriginPatterns;
        }
    }

    public static class LedgerCheckpointProperties {
        private String mongoUri = "";
        private String filePath = "";

        public String getMongoUri() {
            return mongoUri;
        }

        public void setMongoUri(String mongoUri) {
            this.mongoUri = mongoUri == null ? "" : mongoUri.trim();
        }

        public String getFilePath() {
            return filePath;
        }

        public void setFilePath(String filePath) {
            this.filePath = filePath == null ? "" : filePath.trim();
        }
    }

    /**
     * Validates critical secrets at startup without ever logging secret material.
     */
    @Component
    public static class StartupValidator {

        public StartupValidator(VaultProperties properties, Environment environment) {
            boolean isProd = environment.acceptsProfiles(Profiles.of("prod"));
            if (isProd) {
                validateProd(properties, environment.getProperty("spring.mongodb.uri", ""));
            } else {
                validateNonProdLedgerKeyIfPresent(properties);
            }
        }

        public static void validateProd(VaultProperties properties, String mongoUri) {
            if (mongoUri == null || mongoUri.isBlank()
                    || (!mongoUri.startsWith("mongodb://") && !mongoUri.startsWith("mongodb+srv://"))
                    || mongoUri.contains("<username>") || mongoUri.contains("<password>")) {
                throw new IllegalStateException(
                        "Production startup aborted: MONGODB_URI must be set to a valid MongoDB connection string.");
            }

            String rawKey = properties.getLedgerKey();
            if (rawKey == null || rawKey.isBlank() || rawKey.contains("REPLACE_WITH")) {
                throw new IllegalStateException(
                        "Production startup aborted: TV_LEDGER_KEY must be set to a Base64-encoded 32+ byte secret.");
            }
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(rawKey.trim().getBytes(StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ex) {
                throw new IllegalStateException(
                        "Production startup aborted: TV_LEDGER_KEY is not valid Base64.");
            }
            if (decoded.length < MIN_LEDGER_KEY_BYTES) {
                throw new IllegalStateException(
                        "Production startup aborted: TV_LEDGER_KEY must decode to at least 32 bytes.");
            }

            String adminEmail = properties.getAdmin().getEmail();
            if (adminEmail == null || adminEmail.isBlank() || !EMAIL_PATTERN.matcher(adminEmail.trim()).matches()
                    || "admin@example.com".equalsIgnoreCase(adminEmail.trim())) {
                throw new IllegalStateException(
                        "Production startup aborted: TV_ADMIN_EMAIL must be a valid non-example admin email.");
            }

            String adminPassword = properties.getAdmin().getPassword();
            if (adminPassword == null || adminPassword.length() < MIN_ADMIN_PASSWORD_LENGTH
                    || adminPassword.contains("REPLACE_WITH")) {
                throw new IllegalStateException(
                        "Production startup aborted: TV_ADMIN_PASSWORD must be at least 10 characters.");
            }
        }

        private static void validateNonProdLedgerKeyIfPresent(VaultProperties properties) {
            String rawKey = properties.getLedgerKey();
            if (rawKey != null && !rawKey.isBlank()) {
                byte[] decoded = Base64.getDecoder().decode(rawKey.trim().getBytes(StandardCharsets.UTF_8));
                if (decoded.length < MIN_LEDGER_KEY_BYTES) {
                    throw new IllegalStateException(
                            "Configuration error: TV_LEDGER_KEY must decode to at least 32 bytes.");
                }
            }
        }
    }
}
