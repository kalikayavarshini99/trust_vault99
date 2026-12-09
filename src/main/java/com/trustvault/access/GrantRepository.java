package com.trustvault.access;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface GrantRepository extends MongoRepository<AccessGrant, ObjectId> {

    Optional<AccessGrant> findByDocumentIdAndGranteeIdAndStatus(
            String documentId,
            String granteeId,
            GrantStatus status);

    List<AccessGrant> findByDocumentIdAndStatusOrderByGrantedAtDesc(String documentId, GrantStatus status);

    List<AccessGrant> findByGranteeIdAndStatusOrderByGrantedAtDesc(String granteeId, GrantStatus status);

    List<AccessGrant> findByGrantedByAndStatusOrderByGrantedAtDesc(String grantedBy, GrantStatus status);

    List<AccessGrant> findByDocumentIdInAndStatus(Collection<String> documentIds, GrantStatus status);

    long countByGrantedByAndStatus(String grantedBy, GrantStatus status);

    long countByStatus(GrantStatus status);
}
