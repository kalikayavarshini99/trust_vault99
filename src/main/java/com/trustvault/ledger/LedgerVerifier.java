package com.trustvault.ledger;

import com.trustvault.ledger.LedgerCheckpointStore.CheckpointSnapshot;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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
    private static final Pattern HEX_64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Logger log = LoggerFactory.getLogger(LedgerVerifier.class);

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
                    return fail(
                            totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (unexpected seq #" + event.getSeq() + ")",
                            checkedAt);
                }
                if (event.getAt() == null) {
                    return fail(
                            totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (missing timestamp)",
                            checkedAt);
                }
                if (!isHex64(event.getPrevMac()) || !isHex64(event.getMac())) {
                    return fail(
                            totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (malformed MAC format)",
                            checkedAt);
                }
                if (!expectedPrevMac.equals(event.getPrevMac())) {
                    return fail(
                            totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
                            "Chain broken at #" + expectedSeq + " (prevMac mismatch)",
                            checkedAt);
                }
                if (expectedSeq == 0L && (event.getAction() != LedgerAction.USER_REGISTERED
                        || !"genesis".equals(event.getDetail()))) {
                    return fail(
                            totalProcessed, expectedSeq - 1L, 0L, lastMac,
                            "Chain broken at #0 (invalid genesis event)",
                            checkedAt);
                }
                if (!ledgerMac.matches(event)) {
                    return fail(
                            totalProcessed, expectedSeq - 1L, expectedSeq, lastMac,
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

        long totalCollectionCount = mongoTemplate.count(new Query(), LedgerEvent.class);
        if (totalCollectionCount != totalProcessed) {
            long brokenSeq = totalProcessed == 0L ? 0L : expectedSeq;
            return fail(
                    totalProcessed, expectedSeq - 1L, brokenSeq, lastMac,
                    "Chain integrity compromised: collection has " + totalCollectionCount
                            + " documents but verified sequence count is " + totalProcessed,
                    checkedAt);
        }

        if (totalProcessed == 0L) {
            if (requireCheckpoint) {
                CheckpointSnapshot cpSnapshot = checkpointStore.readAuthoritative(mongoTemplate);
                if (cpSnapshot.checkpoint() != null) {
                    return fail(
                            0L, -1L, 0L, null,
                            "Tail truncation detected at #0 (checkpoint expects #"
                                    + cpSnapshot.checkpoint().getSeq() + ")",
                            checkedAt);
                }
            }
            return fail(
                    0L, -1L, 0L, null,
                    "Ledger is empty (genesis event #0 missing)", checkedAt);
        }

        long latestSeq = expectedSeq - 1L;
        if (requireCheckpoint) {
            CheckpointSnapshot cpSnapshot = checkpointStore.readAuthoritative(mongoTemplate);
            if (cpSnapshot.error() != null) {
                return fail(
                        totalProcessed, latestSeq, latestSeq, lastMac,
                        cpSnapshot.error(), checkedAt);
            }
            LedgerCheckpoint cp = cpSnapshot.checkpoint();
            if (cp == null) {
                return fail(
                        totalProcessed, latestSeq, latestSeq, lastMac,
                        "Ledger checkpoint missing (expected anchor at #" + latestSeq + ")", checkedAt);
            }
            if (latestSeq < cp.getSeq()) {
                return fail(
                        totalProcessed, latestSeq, latestSeq + 1L, lastMac,
                        "Tail truncation detected after #" + latestSeq + " (checkpoint expects #" + cp.getSeq() + ")",
                        checkedAt);
            }
            LedgerCheckpoint primary = cpSnapshot.primary();
            if (primary == null) {
                return fail(
                        totalProcessed, latestSeq, latestSeq, lastMac,
                        "Primary ledger checkpoint missing (expected anchor at #" + latestSeq + ")", checkedAt);
            }
            if (primary.getSeq() < latestSeq) {
                return fail(
                        totalProcessed, latestSeq, primary.getSeq() + 1L, lastMac,
                        "Primary ledger checkpoint rollback/staleness detected (primary at #"
                                + primary.getSeq() + ", ledger at #" + latestSeq + ")",
                        checkedAt);
            }
            LedgerEvent checkpointEvent = mongoTemplate.findOne(
                    Query.query(Criteria.where("seq").is(cp.getSeq())),
                    LedgerEvent.class);
            if (checkpointEvent == null || checkpointEvent.getMac() == null
                    || !MessageDigest.isEqual(
                            checkpointEvent.getMac().getBytes(StandardCharsets.UTF_8),
                            cp.getHeadMac().getBytes(StandardCharsets.UTF_8))) {
                return fail(
                        totalProcessed, latestSeq, cp.getSeq(), lastMac,
                        "Chain broken at #" + cp.getSeq() + " (checkpoint MAC mismatch)",
                        checkedAt);
            }
        }

        return new LedgerVerificationResult(
                true, totalProcessed, latestSeq, null, lastMac,
                "Verified through #" + latestSeq, checkedAt);
    }

    private static boolean isHex64(String value) {
        return value != null && HEX_64.matcher(value).matches();
    }

    private static LedgerVerificationResult fail(
            long totalEvents,
            long latestSeq,
            Long firstBrokenSeq,
            String latestMac,
            String summary,
            Instant checkedAt) {
        log.error("ALERT: Ledger integrity verification failed: {}", summary);
        return new LedgerVerificationResult(
                false, totalEvents, latestSeq, firstBrokenSeq, latestMac, summary, checkedAt);
    }
}
