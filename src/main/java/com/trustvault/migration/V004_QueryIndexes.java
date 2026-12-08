package com.trustvault.migration;

import com.trustvault.ledger.LedgerIndexes;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.stereotype.Component;

/**
 * Adds secondary compound indexes to speed up dashboard grant counts and filtered ledger queries.
 */
@Component
public class V004_QueryIndexes implements Migration {

    @Override
    public String version() {
        return "V004";
    }

    @Override
    public String description() {
        return "Create compound query indexes for grants and ledger_events";
    }

    @Override
    public String checksum() {
        return "v004-query-indexes-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("grants")
                .createIndex(new Index()
                        .on("grantedBy", Sort.Direction.ASC)
                        .on("status", Sort.Direction.ASC)
                        .named("idx_grants_granted_by_status"));
        LedgerIndexes.ensureQueryIndexes(mongoTemplate);
    }
}
