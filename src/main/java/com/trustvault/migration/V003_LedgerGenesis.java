package com.trustvault.migration;

import com.trustvault.ledger.AuditLedger;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.stereotype.Component;

/**
 * Inserts the genesis ledger event (seq 0) if ledger_events is empty.
 */
@Component
public class V003_LedgerGenesis implements Migration {

    private final AuditLedger auditLedger;

    public V003_LedgerGenesis(AuditLedger auditLedger) {
        this.auditLedger = auditLedger;
    }

    @Override
    public String version() {
        return "V003";
    }

    @Override
    public String description() {
        return "Insert genesis ledger event (seq 0) if ledger_events is empty";
    }

    @Override
    public String checksum() {
        return "v003-ledger-genesis-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        auditLedger.initGenesisIfAbsent();
    }
}
