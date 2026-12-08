package com.trustvault.common.dto;

import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEvent;
import com.trustvault.ledger.LedgerOutcome;
import java.time.Instant;

/**
 * Immutable public view of an audit ledger event (never exposes MongoDB ObjectId).
 */
public record LedgerEventSummary(
        long seq,
        Instant at,
        String actorId,
        String actorEmail,
        LedgerAction action,
        String documentId,
        String documentName,
        String subjectUserId,
        String detail,
        LedgerOutcome outcome,
        String ip,
        String prevMac,
        String mac
) {
    public static LedgerEventSummary from(LedgerEvent event) {
        return new LedgerEventSummary(
                event.getSeq(),
                event.getAt(),
                event.getActorId(),
                event.getActorEmail(),
                event.getAction(),
                event.getDocumentId(),
                event.getDocumentName(),
                event.getSubjectUserId(),
                event.getDetail(),
                event.getOutcome(),
                event.getIp(),
                event.getPrevMac(),
                event.getMac());
    }
}
