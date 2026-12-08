package com.trustvault.ledger;

/**
 * Immutable input record passed to AuditLedger.append(...).
 */
public record LedgerEntry(
        String actorId,
        String actorEmail,
        LedgerAction action,
        String documentId,
        String documentName,
        String subjectUserId,
        String detail,
        LedgerOutcome outcome,
        String ip
) {
}
