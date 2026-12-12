package com.trustvault.migration;

import java.util.concurrent.TimeUnit;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.stereotype.Component;

/**
 * Adds indexes for login history (90-day TTL), per-user starred documents,
 * and Trash soft-delete / retention queries.
 */
@Component
public class V008_SecurityAndVaultEnhancements implements Migration {

    @Override
    public String version() {
        return "V008";
    }

    @Override
    public String description() {
        return "Create indexes for login_history, starred_documents, and trash lifecycle queries";
    }

    @Override
    public String checksum() {
        return "v008-security-vault-enhancements-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("login_history")
                .createIndex(new Index()
                        .on("userId", Sort.Direction.ASC)
                        .on("at", Sort.Direction.DESC)
                        .named("idx_login_history_user_at"));
        mongoTemplate.indexOps("login_history")
                .createIndex(new Index()
                        .on("expiresAt", Sort.Direction.ASC)
                        .expire(0, TimeUnit.SECONDS)
                        .named("idx_login_history_ttl"));

        mongoTemplate.indexOps("starred_documents")
                .createIndex(new Index()
                        .on("userId", Sort.Direction.ASC)
                        .on("documentId", Sort.Direction.ASC)
                        .unique()
                        .named("idx_starred_user_doc"));
        mongoTemplate.indexOps("starred_documents")
                .createIndex(new Index()
                        .on("userId", Sort.Direction.ASC)
                        .on("starredAt", Sort.Direction.DESC)
                        .named("idx_starred_user_at"));

        mongoTemplate.indexOps("documents")
                .createIndex(new Index()
                        .on("ownerId", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .on("trashedAt", Sort.Direction.DESC)
                        .named("idx_documents_owner_status_trashed"));
        mongoTemplate.indexOps("documents")
                .createIndex(new Index()
                        .on("status", Sort.Direction.ASC)
                        .on("purgeAfter", Sort.Direction.ASC)
                        .named("idx_documents_status_purge_after"));
    }
}
