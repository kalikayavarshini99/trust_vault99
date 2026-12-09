package com.trustvault.migration;

import com.trustvault.ledger.LedgerCheckpointStore;
import com.trustvault.ledger.LedgerEvent;
import com.trustvault.ledger.LedgerVerificationResult;
import com.trustvault.ledger.LedgerVerifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Component;

/**
 * Seeds the initial signed monotonic ledger checkpoint from the latest verified event
 * for existing deployments upgrading to checkpoint-protected tail-truncation detection.
 */
@Component
public class V005_LedgerCheckpoints implements Migration {

    private static final Logger log = LoggerFactory.getLogger(V005_LedgerCheckpoints.class);

    private final LedgerVerifier ledgerVerifier;
    private final LedgerCheckpointStore checkpointStore;

    public V005_LedgerCheckpoints(LedgerVerifier ledgerVerifier, LedgerCheckpointStore checkpointStore) {
        this.ledgerVerifier = ledgerVerifier;
        this.checkpointStore = checkpointStore;
    }

    @Override
    public String version() {
        return "V005";
    }

    @Override
    public String description() {
        return "Seed initial signed monotonic ledger checkpoint for verified chains";
    }

    @Override
    public String checksum() {
        return "v005-ledger-checkpoints-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        LedgerVerificationResult chainCheck = ledgerVerifier.verifyChainOnly(mongoTemplate);
        if (!chainCheck.valid()) {
            log.error("ALERT: Skipping initial ledger checkpoint seed because existing chain failed verification: {}",
                    chainCheck.summary());
            return;
        }
        LedgerEvent latest = mongoTemplate.findOne(
                new Query().with(Sort.by(Sort.Direction.DESC, "seq")).limit(1),
                LedgerEvent.class);
        if (latest != null) {
            checkpointStore.seedIfAbsent(latest);
        }
    }
}
