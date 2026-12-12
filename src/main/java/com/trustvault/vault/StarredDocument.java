package com.trustvault.vault;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Per-user starred document marker linking a user public ID to a document public ID.
 * Never grants access permissions; Gatekeeper and SharingService remain authoritative.
 */
@Document("starred_documents")
public class StarredDocument {

    @Id
    private ObjectId id;
    private String userId;
    private String documentId;
    private Instant starredAt;

    public StarredDocument() {
    }

    public StarredDocument(String userId, String documentId, Instant starredAt) {
        this.userId = userId;
        this.documentId = documentId;
        this.starredAt = starredAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getUserId() {
        return userId;
    }

    public String getDocumentId() {
        return documentId;
    }

    public Instant getStarredAt() {
        return starredAt;
    }
}
