package com.trustvault.vault;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface DocumentRepository extends MongoRepository<VaultDocument, ObjectId> {

    Optional<VaultDocument> findByPublicId(String publicId);

    List<VaultDocument> findByOwnerIdAndStatusOrderByCreatedAtDesc(String ownerId, DocumentStatus status);

    List<VaultDocument> findByOwnerIdAndStatusOrderByTrashedAtDesc(String ownerId, DocumentStatus status);

    List<VaultDocument> findByOwnerId(String ownerId);

    List<VaultDocument> findByPublicIdInAndStatus(Collection<String> publicIds, DocumentStatus status);

    List<VaultDocument> findByOwnerIdAndStatusAndPurgeAfterLessThanEqual(
            String ownerId, DocumentStatus status, Instant cutoff);

    long countByPublicIdInAndStatus(Collection<String> publicIds, DocumentStatus status);

    long countByStatus(DocumentStatus status);

    void deleteByOwnerId(String ownerId);
}
