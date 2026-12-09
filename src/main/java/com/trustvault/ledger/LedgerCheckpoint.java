package com.trustvault.ledger;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Signed monotonic ledger high-water checkpoint used to detect tail truncation.
 */
@Document("ledger_checkpoints")
public class LedgerCheckpoint {

    public static final String PRIMARY_ID = "primary";

    @Id
    private String id;
    private long seq;
    private String headMac;
    private Instant at;
    private String checkpointMac;

    public LedgerCheckpoint() {
    }

    public LedgerCheckpoint(String id, long seq, String headMac, Instant at, String checkpointMac) {
        this.id = id;
        this.seq = seq;
        this.headMac = headMac;
        this.at = at;
        this.checkpointMac = checkpointMac;
    }

    public String getId() {
        return id;
    }

    public long getSeq() {
        return seq;
    }

    public String getHeadMac() {
        return headMac;
    }

    public Instant getAt() {
        return at;
    }

    public String getCheckpointMac() {
        return checkpointMac;
    }
}
