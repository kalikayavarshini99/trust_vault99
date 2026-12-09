package com.trustvault.migration;

import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.stereotype.Component;

/**
 * Adds covering sort/count indexes for active shared documents, sent/received notifications,
 * and admin document metrics without altering uniqueness guarantees.
 */
@Component
public class V007_PerformanceIndexes implements Migration {

    @Override
    public String version() {
        return "V007";
    }

    @Override
    public String description() {
        return "Create sort and status indexes for grants and active documents";
    }

    @Override
    public String checksum() {
        return "v007-performance-indexes-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("grants")
                .createIndex(new Index()
                        .on("granteeId", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .on("grantedAt", Sort.Direction.DESC)
                        .named("idx_grants_grantee_status_at"));
        mongoTemplate.indexOps("grants")
                .createIndex(new Index()
                        .on("grantedBy", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .on("grantedAt", Sort.Direction.DESC)
                        .named("idx_grants_granted_by_status_at"));
        mongoTemplate.indexOps("documents")
                .createIndex(new Index()
                        .on("status", Sort.Direction.ASC)
                        .named("idx_documents_status"));
    }
}
