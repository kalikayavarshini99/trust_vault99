package com.trustvault.common.util;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Generates and validates 128-bit cryptographically random public identifiers.
 * MongoDB ObjectIds are never exposed externally.
 */
public final class PublicIdGenerator {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final int RANDOM_BYTES = 16; // 128 bits -> 22 base64url chars

    private static final Pattern USER_ID_PATTERN = Pattern.compile("^usr_[A-Za-z0-9_-]{22}$");
    private static final Pattern DOC_ID_PATTERN = Pattern.compile("^doc_[A-Za-z0-9_-]{22}$");
    private static final Pattern GRANT_ID_PATTERN = Pattern.compile("^grt_[A-Za-z0-9_-]{22}$");

    private PublicIdGenerator() {
    }

    public static String newUserId() {
        return "usr_" + randomToken();
    }

    public static String newDocumentId() {
        return "doc_" + randomToken();
    }

    public static String newGrantId() {
        return "grt_" + randomToken();
    }

    public static boolean isValidUserId(String id) {
        return id != null && USER_ID_PATTERN.matcher(id).matches();
    }

    public static boolean isValidDocumentId(String id) {
        return id != null && DOC_ID_PATTERN.matcher(id).matches();
    }

    public static boolean isValidGrantId(String id) {
        return id != null && GRANT_ID_PATTERN.matcher(id).matches();
    }

    private static String randomToken() {
        byte[] bytes = new byte[RANDOM_BYTES];
        RANDOM.nextBytes(bytes);
        return URL_ENCODER.encodeToString(bytes);
    }
}
