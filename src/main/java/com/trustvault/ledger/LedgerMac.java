package com.trustvault.ledger;

import com.trustvault.config.VaultProperties;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Computes and verifies HMAC-SHA256 signatures over canonical ledger event fields + prevMac.
 *
 * Canonical format (fixed order, "|" delimiter with % and | percent-escaped, nulls written as "-"):
 *   seq | atEpochMillis | actorId | actorEmail | action | documentId | documentName |
 *   subjectUserId | detail | outcome | ip | prevMac
 */
@Component
public class LedgerMac {

    public static final String GENESIS_PREV_MAC = "0".repeat(64);
    private static final String HMAC_ALG = "HmacSHA256";

    private final byte[] keyBytes;

    public LedgerMac(VaultProperties properties) {
        this.keyBytes = properties.decodedLedgerKey();
        if (this.keyBytes.length < 32) {
            throw new IllegalStateException("TV_LEDGER_KEY must decode to at least 32 bytes.");
        }
    }

    public String compute(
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
            String prevMac) {
        String canonical = canonicalize(
                seq, at, actorId, actorEmail, action, documentId, documentName,
                subjectUserId, detail, outcome, ip, prevMac);
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(keyBytes, HMAC_ALG));
            byte[] raw = mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(raw);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to compute ledger HMAC-SHA256", ex);
        }
    }

    public String computeFor(LedgerEvent event) {
        return compute(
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
                event.getPrevMac());
    }

    public boolean matches(LedgerEvent event) {
        if (event.getMac() == null || event.getPrevMac() == null) {
            return false;
        }
        String expected = computeFor(event);
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                event.getMac().getBytes(StandardCharsets.UTF_8));
    }

    public String computeCheckpointMac(long seq, String headMac, Instant at) {
        long atMillis = at == null ? 0L : at.truncatedTo(ChronoUnit.MILLIS).toEpochMilli();
        String canonical = String.join("|",
                "CHECKPOINT",
                Long.toString(seq),
                escape(headMac),
                Long.toString(atMillis));
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(keyBytes, HMAC_ALG));
            byte[] raw = mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(raw);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to compute ledger checkpoint HMAC-SHA256", ex);
        }
    }

    public boolean matchesCheckpoint(LedgerCheckpoint checkpoint) {
        if (checkpoint == null || checkpoint.getHeadMac() == null || checkpoint.getCheckpointMac() == null) {
            return false;
        }
        String expected = computeCheckpointMac(checkpoint.getSeq(), checkpoint.getHeadMac(), checkpoint.getAt());
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                checkpoint.getCheckpointMac().getBytes(StandardCharsets.UTF_8));
    }

    public static String canonicalize(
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
            String prevMac) {
        long atMillis = at == null ? 0L : at.truncatedTo(ChronoUnit.MILLIS).toEpochMilli();
        return String.join("|",
                Long.toString(seq),
                Long.toString(atMillis),
                escape(actorId),
                escape(actorEmail),
                escape(action != null ? action.name() : null),
                escape(documentId),
                escape(documentName),
                escape(subjectUserId),
                escape(detail),
                escape(outcome != null ? outcome.name() : null),
                escape(ip),
                escape(prevMac));
    }

    private static String escape(String value) {
        if (value == null) {
            return "-";
        }
        return value
                .replace("%", "%25")
                .replace("|", "%7C")
                .replace("\r", "%0D")
                .replace("\n", "%0A");
    }
}
