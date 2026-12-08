package com.trustvault.access;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Sharing grant linking a document public ID to a specific grantee user public ID.
 */
@Document("grants")
public class AccessGrant {

    @Id
    private ObjectId id;
    private String publicId;
    private String documentId;
    private String granteeId;
    private GrantLevel level;
    private GrantStatus status;
    private String grantedBy;
    private Instant grantedAt;
    private String revokedBy;
    private Instant revokedAt;

    public AccessGrant() {
    }

    public AccessGrant(
            String publicId,
            String documentId,
            String granteeId,
            GrantLevel level,
            GrantStatus status,
            String grantedBy,
            Instant grantedAt) {
        this.publicId = publicId;
        this.documentId = documentId;
        this.granteeId = granteeId;
        this.level = level;
        this.status = status;
        this.grantedBy = grantedBy;
        this.grantedAt = grantedAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getPublicId() {
        return publicId;
    }

    public String getDocumentId() {
        return documentId;
    }

    public String getGranteeId() {
        return granteeId;
    }

    public GrantLevel getLevel() {
        return level;
    }

    public GrantStatus getStatus() {
        return status;
    }

    public String getGrantedBy() {
        return grantedBy;
    }

    public Instant getGrantedAt() {
        return grantedAt;
    }

    public String getRevokedBy() {
        return revokedBy;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public void updateLevel(GrantLevel newLevel, String updatedBy, Instant updatedAt) {
        this.level = newLevel;
        this.grantedBy = updatedBy;
        this.grantedAt = updatedAt;
    }

    public void revoke(String revokedBy, Instant revokedAt) {
        this.status = GrantStatus.REVOKED;
        this.revokedBy = revokedBy;
        this.revokedAt = revokedAt;
    }
}
