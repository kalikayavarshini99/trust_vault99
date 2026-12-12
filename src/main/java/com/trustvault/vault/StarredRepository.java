package com.trustvault.vault;

import java.util.List;
import java.util.Optional;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface StarredRepository extends MongoRepository<StarredDocument, ObjectId> {

    Optional<StarredDocument> findByUserIdAndDocumentId(String userId, String documentId);

    List<StarredDocument> findByUserIdOrderByStarredAtDesc(String userId);

    void deleteByUserIdAndDocumentId(String userId, String documentId);

    void deleteByDocumentId(String documentId);

    void deleteByUserId(String userId);
}
