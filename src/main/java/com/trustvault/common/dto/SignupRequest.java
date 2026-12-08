package com.trustvault.common.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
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
        @Size(min = 10, max = 128, message = "Password must be at least 10 characters")
        String password
) {
    public SignupRequest {
        email = email == null ? null : email.trim();
    }
}
