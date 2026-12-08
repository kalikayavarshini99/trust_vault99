package com.trustvault.ledger;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Component;

/**
 * Walks ledger_events in ascending sequence order from genesis (#0) and verifies
 * sequence continuity, prevMac chaining, and HMAC-SHA256 integrity.
 */
@Component
public class LedgerVerifier {

    private static final int BATCH_SIZE = 500;

    private final LedgerMac ledgerMac;
    private final Clock clock;

    public LedgerVerifier(LedgerMac ledgerMac, Clock clock) {
        this.ledgerMac = ledgerMac;
        this.clock = clock;
    }

    public LedgerVerificationResult verify(MongoTemplate mongoTemplate) {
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
                if (totalProcessed == 0L) {
                    return new LedgerVerificationResult(
                            false, 0L, -1L, 0L, null,
                            "Ledger is empty (genesis event #0 missing)", checkedAt);
                }
                long latestSeq = expectedSeq - 1L;
                return new LedgerVerificationResult(
                        true, totalProcessed, latestSeq, null, lastMac,
                        "Verified through #" + latestSeq, checkedAt);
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
                long latestSeq = expectedSeq - 1L;
                return new LedgerVerificationResult(
                        true, totalProcessed, latestSeq, null, lastMac,
                        "Verified through #" + latestSeq, checkedAt);
            }
        }
    }
}
