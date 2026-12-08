package com.trustvault.ledger;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;

/**
 * Immutable summary of a full-chain ledger verification run.
 */
public record LedgerVerificationResult(
        boolean valid,
        long totalEvents,
        long latestSeq,
        Long firstBrokenSeq,
        String headMac,
        String summary,
        Instant checkedAt
) implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;
}
