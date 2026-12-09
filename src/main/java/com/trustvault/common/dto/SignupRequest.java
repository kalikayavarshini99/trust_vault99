package com.trustvault.common.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Immutable signup DTO. Intentionally contains no role field to prevent mass assignment (T08).
 */
public record SignupRequest(
        @NotBlank(message = "Email is required")
        @Email(message = "Please enter a valid email address")
        @Size(max = 254, message = "Email must be 254 characters or fewer")
        String email,

        @NotBlank(message = "Display name is required")
        @Size(min = 1, max = 80, message = "Display name must be between 1 and 80 characters")
        String displayName,

        @NotBlank(message = "Password is required")
        @Size(min = 10, max = 128, message = "Password must be between 10 and 128 characters")
        @Pattern(regexp = PASSWORD_PATTERN, message = PASSWORD_RULE_MESSAGE)
        String password
) {
    public static final String PASSWORD_PATTERN =
            "^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[^A-Za-z0-9\\s])\\S{10,128}$";
    public static final String PASSWORD_RULE_MESSAGE =
            "Password must be 10–128 characters with uppercase, lowercase, number, and symbol (no spaces).";
    private static final java.util.regex.Pattern COMPILED_PASSWORD_PATTERN =
            java.util.regex.Pattern.compile(PASSWORD_PATTERN);

    public SignupRequest {
        email = email == null ? null : email.trim();
    }

    public static boolean isValidPassword(String rawPassword) {
        return rawPassword != null && COMPILED_PASSWORD_PATTERN.matcher(rawPassword).matches();
    }
}
