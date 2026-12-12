package com.trustvault.identity;

import java.util.List;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface LoginHistoryRepository extends MongoRepository<LoginHistoryEntry, ObjectId> {

    List<LoginHistoryEntry> findTop20ByUserIdOrderByAtDesc(String userId);

    void deleteByUserId(String userId);
}
