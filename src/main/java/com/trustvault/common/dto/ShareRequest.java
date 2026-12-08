package com.trustvault.common.dto;

import com.trustvault.access.GrantLevel;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Immutable request DTO to share a document with a registered user or update their access level.
 */
public record ShareRequest(
        @NotBlank(message = "Recipient email is required")
        @Email(message = "Please enter a valid recipient email")
        @Size(max = 254)
        String email,

        @NotNull(message = "Permission level is required")
        GrantLevel level
) {
    public ShareRequest {
        email = email == null ? null : email.trim();
    }
}
