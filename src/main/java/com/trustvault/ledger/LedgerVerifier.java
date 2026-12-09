package com.trustvault.ledger;

import com.trustvault.ledger.LedgerCheckpointStore.CheckpointSnapshot;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Component;

/**
 * Walks ledger_events in ascending sequence order from genesis (#0), verifies sequence continuity,
 * prevMac chaining, and HMAC-SHA256 integrity, and checks against the signed monotonic checkpoint
 * to detect tail truncation.
 */
@Component
public class LedgerVerifier {

    private static final int BATCH_SIZE = 500;

    private final LedgerMac ledgerMac;
    private final LedgerCheckpointStore checkpointStore;
    private final Clock clock;

    public LedgerVerifier(LedgerMac ledgerMac, LedgerCheckpointStore checkpointStore, Clock clock) {
        this.ledgerMac = ledgerMac;
        this.checkpointStore = checkpointStore;
        this.clock = clock;
    }

    public LedgerVerificationResult verify(MongoTemplate mongoTemplate) {
        return verifyInternal(mongoTemplate, true);
    }

    public LedgerVerificationResult verifyChainOnly(MongoTemplate mongoTemplate) {
        return verifyInternal(mongoTemplate, false);
    }

    private LedgerVerificationResult verifyInternal(MongoTemplate mongoTemplate, boolean requireCheckpoint) {
        Instant checkedAt = Instant.now(clock);
        long expectedSeq = 0L;
        long totalProcessed = 0L;
        String expectedPrevMac = LedgerMac.GENESIS_PREV_MAC;
        String lastMac = LedgerMac.GENESIS_PREV_MAC;

        while (true) {
            Query query = Query.query(Criteria.where("seq").gte(expectedSeq))
                    .with(Sort.by(Sort.Direction.ASC, "seq"))
                    .limit(BATCH_SIZE);
            List<LedgerEvent> batch = mongoTemplate.find(query, LedgerEvent.class);

            if (batch.isEmpty()) {
                break;
            }

            for (LedgerEvent event : batch) {
                if (event.getSeq() != expectedSeq) {
                    return new LedgerVerificationResult(
                            false, totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (unexpected seq #" + event.getSeq() + ")",
                            checkedAt);
                }
                if (!expectedPrevMac.equals(event.getPrevMac())) {
                    return new LedgerVerificationResult(
                            false, totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (prevMac mismatch)",
                            checkedAt);
                }
                if (!ledgerMac.matches(event)) {
                    return new LedgerVerificationResult(
                            false, totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (HMAC mismatch)",
                            checkedAt);
                }
                expectedPrevMac = event.getMac();
                lastMac = event.getMac();
                expectedSeq++;
                totalProcessed++;
            }

            if (batch.size() < BATCH_SIZE) {
                break;
            }
        }

        if (totalProcessed == 0L) {
            if (requireCheckpoint) {
                CheckpointSnapshot cpSnapshot = checkpointStore.readAuthoritative(mongoTemplate);
                if (cpSnapshot.checkpoint() != null) {
                    return new LedgerVerificationResult(
                            false, 0L, -1L, 0L, null,
                            "Tail truncation detected at #0 (checkpoint expects #"
                                    + cpSnapshot.checkpoint().getSeq() + ")",
                            checkedAt);
                }
            }
            return new LedgerVerificationResult(
                    false, 0L, -1L, 0L, null,
                    "Ledger is empty (genesis event #0 missing)", checkedAt);
        }

        long latestSeq = expectedSeq - 1L;
        if (requireCheckpoint) {
            CheckpointSnapshot cpSnapshot = checkpointStore.readAuthoritative(mongoTemplate);
            if (cpSnapshot.error() != null) {
                return new LedgerVerificationResult(
                        false, totalProcessed, latestSeq, latestSeq, lastMac,
                        cpSnapshot.error(), checkedAt);
            }
            LedgerCheckpoint cp = cpSnapshot.checkpoint();
            if (cp == null) {
                return new LedgerVerificationResult(
                        false, totalProcessed, latestSeq, latestSeq, lastMac,
                        "Ledger checkpoint missing (expected anchor at #" + latestSeq + ")", checkedAt);
            }
            if (latestSeq < cp.getSeq()) {
                return new LedgerVerificationResult(
                        false, totalProcessed, latestSeq, latestSeq + 1L, lastMac,
                        "Tail truncation detected after #" + latestSeq + " (checkpoint expects #" + cp.getSeq() + ")",
                        checkedAt);
            }
            LedgerEvent checkpointEvent = mongoTemplate.findOne(
                    Query.query(Criteria.where("seq").is(cp.getSeq())),
                    LedgerEvent.class);
            if (checkpointEvent == null || checkpointEvent.getMac() == null
                    || !MessageDigest.isEqual(
                            checkpointEvent.getMac().getBytes(StandardCharsets.UTF_8),
                            cp.getHeadMac().getBytes(StandardCharsets.UTF_8))) {
                return new LedgerVerificationResult(
                        false, totalProcessed, latestSeq, cp.getSeq(), lastMac,
                        "Chain broken at #" + cp.getSeq() + " (checkpoint MAC mismatch)",
                        checkedAt);
            }
        }

        return new LedgerVerificationResult(
                true, totalProcessed, latestSeq, null, lastMac,
                "Verified through #" + latestSeq, checkedAt);
    }
}
