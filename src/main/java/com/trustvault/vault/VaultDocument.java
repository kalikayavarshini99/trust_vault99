package com.trustvault.vault;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Document metadata persisted in the documents collection.
 * Binary contents reside separately in GridFS bucket "vault".
 */
@Document("documents")
public class VaultDocument {

    @Id
    private ObjectId id;
    private String publicId;
    private String ownerId;
    private String fileName;
    private String contentType;
    private long sizeBytes;
    private String sha256;
    private ObjectId gridFsId;
    private DocumentStatus status;
    private Instant createdAt;
    private Instant updatedAt;
    private Instant trashedAt;
    private String trashedBy;
    private Instant purgeAfter;
    private Instant deletedAt;

    public VaultDocument() {
    }

    public VaultDocument(
            String publicId,
            String ownerId,
            String fileName,
            String contentType,
            long sizeBytes,
            String sha256,
            ObjectId gridFsId,
            DocumentStatus status,
            Instant createdAt) {
        this.publicId = publicId;
        this.ownerId = ownerId;
        this.fileName = fileName;
        this.contentType = contentType;
        this.sizeBytes = sizeBytes;
        this.sha256 = sha256;
        this.gridFsId = gridFsId;
        this.status = status;
        this.createdAt = createdAt;
        this.updatedAt = createdAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getPublicId() {
        return publicId;
    }

    public String getOwnerId() {
        return ownerId;
    }

    public String getFileName() {
        return fileName;
    }

    public String getContentType() {
        return contentType;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256() {
        return sha256;
    }

    public ObjectId getGridFsId() {
        return gridFsId;
    }

    public DocumentStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt != null ? updatedAt : createdAt;
    }

    public Instant getTrashedAt() {
        return trashedAt;
    }

    public String getTrashedBy() {
        return trashedBy;
    }

    public Instant getPurgeAfter() {
        return purgeAfter;
    }

    public Instant getDeletedAt() {
        return deletedAt;
    }

    public void rename(String newFileName, Instant now) {
        this.fileName = newFileName;
        this.updatedAt = now;
    }

    public void markTrashed(String actorId, Instant now, Instant purgeAfter) {
        this.status = DocumentStatus.TRASHED;
        this.trashedAt = now;
        this.trashedBy = actorId;
        this.purgeAfter = purgeAfter;
        this.updatedAt = now;
    }

    public void restore(Instant now) {
        this.status = DocumentStatus.ACTIVE;
        this.trashedAt = null;
        this.trashedBy = null;
        this.purgeAfter = null;
        this.updatedAt = now;
    }

    public void markDeleted(Instant deletedAt) {
        this.status = DocumentStatus.DELETED;
        this.deletedAt = deletedAt;
        this.updatedAt = deletedAt;
    }
}
