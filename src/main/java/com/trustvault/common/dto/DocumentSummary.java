package com.trustvault.common.dto;

import com.trustvault.vault.VaultDocument;
import java.time.Instant;

/**
 * Immutable public metadata view of a document. Never exposes Mongo ObjectIds or GridFS IDs.
 */
public record DocumentSummary(
        String publicId,
        String fileName,
        String contentType,
        long sizeBytes,
        String sha256,
        String ownerId,
        Instant createdAt,
        Instant updatedAt
) {
    public static DocumentSummary from(VaultDocument doc) {
        return new DocumentSummary(
                doc.getPublicId(),
                doc.getFileName(),
                doc.getContentType(),
                doc.getSizeBytes(),
                doc.getSha256(),
                doc.getOwnerId(),
                doc.getCreatedAt(),
                doc.getUpdatedAt());
    }
}
