package com.trustvault.identity;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface UserRepository extends MongoRepository<User, ObjectId> {

    Optional<User> findByEmail(String email);

    Optional<User> findByPublicId(String publicId);

    List<User> findByPublicIdIn(Collection<String> publicIds);

    boolean existsByEmail(String email);

    boolean existsByRole(UserRole role);
}
