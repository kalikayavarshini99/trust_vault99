package com.trustvault.common.dto;

import com.trustvault.access.GrantLevel;
import java.time.Instant;

/**
 * Immutable view of a document shared with the current user.
 */
public record SharedDocumentItem(
        String documentId,
        String fileName,
        String contentType,
        long sizeBytes,
        String ownerDisplayName,
        String ownerEmail,
        GrantLevel level,
        Instant grantedAt
) {
}
