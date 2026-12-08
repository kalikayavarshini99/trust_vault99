package com.trustvault.migration;

import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.index.PartialIndexFilter;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.stereotype.Component;

/**
 * Creates all core TrustVault unique, partial-unique, and query indexes.
 */
@Component
public class V001_Indexes implements Migration {

    @Override
    public String version() {
        return "V001";
    }

    @Override
    public String description() {
        return "Create core unique and query indexes for users, documents, grants, and ledger_events";
    }

    @Override
    public String checksum() {
        return "v001-indexes-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("users")
                .createIndex(new Index().on("email", Sort.Direction.ASC).unique().named("idx_users_email"));
        mongoTemplate.indexOps("users")
                .createIndex(new Index().on("publicId", Sort.Direction.ASC).unique().named("idx_users_public_id"));

        mongoTemplate.indexOps("documents")
                .createIndex(new Index().on("publicId", Sort.Direction.ASC).unique().named("idx_documents_public_id"));
        mongoTemplate.indexOps("documents")
                .createIndex(new Index()
                        .on("ownerId", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .on("createdAt", Sort.Direction.DESC)
                        .named("idx_documents_owner_status_created"));

        mongoTemplate.indexOps("grants")
                .createIndex(new Index().on("publicId", Sort.Direction.ASC).unique().named("idx_grants_public_id"));
        mongoTemplate.indexOps("grants")
                .createIndex(new Index()
                        .on("documentId", Sort.Direction.ASC)
                        .on("granteeId", Sort.Direction.ASC)
                        .unique()
                        .partial(PartialIndexFilter.of(Criteria.where("status").is("ACTIVE")))
                        .named("idx_grants_doc_grantee_active"));
        mongoTemplate.indexOps("grants")
                .createIndex(new Index()
                        .on("granteeId", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .named("idx_grants_grantee_status"));

        mongoTemplate.indexOps("ledger_events")
                .createIndex(new Index().on("seq", Sort.Direction.ASC).unique().named("idx_ledger_seq"));
        mongoTemplate.indexOps("ledger_events")
                .createIndex(new Index()
                        .on("documentId", Sort.Direction.ASC)
                        .on("seq", Sort.Direction.DESC)
                        .named("idx_ledger_doc_seq"));
    }
}
