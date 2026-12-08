package com.trustvault.ledger;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Immutable append-only audit event stored in ledger_events.
 */
@Document("ledger_events")
public class LedgerEvent {

    @Id
    private ObjectId id;
    private long seq;
    private Instant at;
    private String actorId;
    private String actorEmail;
    private LedgerAction action;
    private String documentId;
    private String documentName;
    private String subjectUserId;
    private String detail;
    private LedgerOutcome outcome;
    private String ip;
    private String prevMac;
    private String mac;

    public LedgerEvent() {
    }

    public LedgerEvent(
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
            String mac) {
        this.seq = seq;
        this.at = at;
        this.actorId = actorId;
        this.actorEmail = actorEmail;
        this.action = action;
        this.documentId = documentId;
        this.documentName = documentName;
        this.subjectUserId = subjectUserId;
        this.detail = detail;
        this.outcome = outcome;
        this.ip = ip;
        this.prevMac = prevMac;
        this.mac = mac;
    }

    public ObjectId getId() {
        return id;
    }

    public long getSeq() {
        return seq;
    }

    public Instant getAt() {
        return at;
    }

    public String getActorId() {
        return actorId;
    }

    public String getActorEmail() {
        return actorEmail;
    }

    public LedgerAction getAction() {
        return action;
    }

    public String getDocumentId() {
        return documentId;
    }

    public String getDocumentName() {
        return documentName;
    }

    public String getSubjectUserId() {
        return subjectUserId;
    }

    public String getDetail() {
        return detail;
    }

    public LedgerOutcome getOutcome() {
        return outcome;
    }

    public String getIp() {
        return ip;
    }

    public String getPrevMac() {
        return prevMac;
    }

    public String getMac() {
        return mac;
    }
}
