package com.trustvault.ledger;

import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;

/**
 * Ensures secondary read-performance indexes on ledger_events while keeping all
 * collection references isolated to the ledger package.
 */
public final class LedgerIndexes {

    private LedgerIndexes() {
    }

    public static void ensureQueryIndexes(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("ledger_events")
                .createIndex(new Index()
                        .on("documentId", Sort.Direction.ASC)
                        .on("at", Sort.Direction.DESC)
                        .named("idx_ledger_doc_at"));
        mongoTemplate.indexOps("ledger_events")
                .createIndex(new Index()
                        .on("action", Sort.Direction.ASC)
                        .on("seq", Sort.Direction.DESC)
                        .named("idx_ledger_action_seq"));
    }
}
