package com.trustvault.ledger;

import com.mongodb.ConnectionString;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.result.UpdateResult;
import com.trustvault.config.VaultProperties;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.SimpleMongoClientDatabaseFactory;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Component;

/**
 * Anchors the latest verified ledger sequence and MAC into an HMAC-signed monotonic checkpoint.
 * Supports primary DB storage plus optional independent external MongoDB URI (TV_CHECKPOINT_MONGODB_URI)
 * and/or external append/atomic file (TV_CHECKPOINT_FILE) so tail truncation cannot escape detection.
 */
@Component
public class LedgerCheckpointStore {

    private static final Logger log = LoggerFactory.getLogger(LedgerCheckpointStore.class);

    private final MongoTemplate primaryMongoTemplate;
    private final LedgerMac ledgerMac;
    private final Clock clock;
    private final Path externalFile;
    private final MongoClient externalMongoClient;
    private final MongoTemplate externalMongoTemplate;

    private volatile String lastSyncError;

    public LedgerCheckpointStore(
            MongoTemplate mongoTemplate,
            LedgerMac ledgerMac,
            VaultProperties properties,
            Clock clock) {
        this.primaryMongoTemplate = mongoTemplate;
        this.ledgerMac = ledgerMac;
        this.clock = clock;

        String fileCfg = properties.getLedgerCheckpoint().getFilePath();
        this.externalFile = (fileCfg == null || fileCfg.isBlank()) ? null : Path.of(fileCfg);

        String externalUri = properties.getLedgerCheckpoint().getMongoUri();
        if (externalUri != null && !externalUri.isBlank()) {
            ConnectionString conn = new ConnectionString(externalUri);
            if (conn.getDatabase() == null || conn.getDatabase().isBlank()) {
                throw new IllegalStateException(
                        "TV_CHECKPOINT_MONGODB_URI must include a target database name.");
            }
            this.externalMongoClient = MongoClients.create(conn);
            this.externalMongoTemplate = new MongoTemplate(
                    new SimpleMongoClientDatabaseFactory(this.externalMongoClient, conn.getDatabase()));
        } else {
            this.externalMongoClient = null;
            this.externalMongoTemplate = null;
        }
    }

    @PreDestroy
    public void shutdown() {
        if (externalMongoClient != null) {
            externalMongoClient.close();
        }
    }

    public synchronized void recordCommitted(LedgerEvent event) {
        if (event == null) {
            return;
        }
        LedgerCheckpoint candidate = buildCandidate(event);
        List<String> errors = new ArrayList<>();
        try {
            upsertMonotonic(primaryMongoTemplate, candidate);
        } catch (RuntimeException ex) {
            log.error("ALERT: Failed to persist primary ledger checkpoint at seq={}", event.getSeq(), ex);
            errors.add("primary checkpoint error: " + ex.getClass().getSimpleName());
        }
        persistExternalStores(candidate, errors);
        this.lastSyncError = errors.isEmpty() ? null : String.join("; ", errors);
    }

    /**
     * Persists the primary DB checkpoint inside the caller's active MongoDB transaction so
     * ledger event insertion and primary checkpoint advancement commit or roll back atomically.
     */
    public void anchorPrimaryInTransaction(MongoTemplate txTemplate, LedgerEvent event) {
        if (event == null) {
            return;
        }
        upsertMonotonic(txTemplate, buildCandidate(event));
    }

    /**
     * Mirrors an already-committed event to configured independent external checkpoint stores.
     */
    public synchronized void recordExternal(LedgerEvent event) {
        if (event == null || (externalMongoTemplate == null && externalFile == null)) {
            return;
        }
        LedgerCheckpoint candidate = buildCandidate(event);
        List<String> errors = new ArrayList<>();
        persistExternalStores(candidate, errors);
        this.lastSyncError = errors.isEmpty() ? null : String.join("; ", errors);
    }

    private LedgerCheckpoint buildCandidate(LedgerEvent event) {
        Instant now = Instant.now(clock).truncatedTo(ChronoUnit.MILLIS);
        String sig = ledgerMac.computeCheckpointMac(event.getSeq(), event.getMac(), now);
        return new LedgerCheckpoint(
                LedgerCheckpoint.PRIMARY_ID,
                event.getSeq(),
                event.getMac(),
                now,
                sig);
    }

    private void persistExternalStores(LedgerCheckpoint candidate, List<String> errors) {
        if (externalMongoTemplate != null) {
            try {
                upsertMonotonic(externalMongoTemplate, candidate);
            } catch (RuntimeException ex) {
                log.error("ALERT: Failed to persist external Mongo ledger checkpoint at seq={}", candidate.getSeq(), ex);
                errors.add("external mongo checkpoint error: " + ex.getClass().getSimpleName());
            }
        }

        if (externalFile != null) {
            try {
                writeMonotonicFile(candidate);
            } catch (IOException ex) {
                log.error("ALERT: Failed to persist external file ledger checkpoint at seq={}", candidate.getSeq(), ex);
                errors.add("external file checkpoint error: " + ex.getClass().getSimpleName());
            }
        }
    }

    public synchronized void seedIfAbsent(LedgerEvent latestVerified) {
        if (latestVerified == null) {
            return;
        }
        LedgerCheckpoint existingPrimary = primaryMongoTemplate.findById(
                LedgerCheckpoint.PRIMARY_ID, LedgerCheckpoint.class);
        if (existingPrimary == null) {
            recordCommitted(latestVerified);
        }
    }

    public CheckpointSnapshot readAuthoritative(MongoTemplate mongoTemplate) {
        List<LedgerCheckpoint> observed = new ArrayList<>();
        List<String> readErrors = new ArrayList<>();

        LedgerCheckpoint primary = mongoTemplate.findById(LedgerCheckpoint.PRIMARY_ID, LedgerCheckpoint.class);
        if (primary != null) {
            observed.add(primary);
        }

        if (externalMongoTemplate != null) {
            try {
                LedgerCheckpoint ext = externalMongoTemplate.findById(
                        LedgerCheckpoint.PRIMARY_ID, LedgerCheckpoint.class);
                if (ext != null) {
                    observed.add(ext);
                }
            } catch (RuntimeException ex) {
                readErrors.add("External Mongo checkpoint unreadable: " + ex.getClass().getSimpleName());
            }
        }

        if (externalFile != null) {
            try {
                LedgerCheckpoint fileCp = readFileCheckpoint();
                if (fileCp != null) {
                    observed.add(fileCp);
                }
            } catch (Exception ex) {
                readErrors.add("External file checkpoint unreadable: " + ex.getClass().getSimpleName());
            }
        }

        if (!readErrors.isEmpty()) {
            return new CheckpointSnapshot(null, primary, String.join("; ", readErrors));
        }

        if (lastSyncError != null) {
            return new CheckpointSnapshot(null, primary, "Checkpoint sync failure: " + lastSyncError);
        }

        LedgerCheckpoint highest = null;
        for (LedgerCheckpoint cp : observed) {
            if (!ledgerMac.matchesCheckpoint(cp)) {
                return new CheckpointSnapshot(null, primary, "Checkpoint HMAC invalid (tampered checkpoint)");
            }
            for (LedgerCheckpoint other : observed) {
                if (cp != other && cp.getSeq() == other.getSeq()) {
                    String aMac = cp.getHeadMac();
                    String bMac = other.getHeadMac();
                    if (aMac == null || bMac == null
                            || !MessageDigest.isEqual(
                                    aMac.getBytes(StandardCharsets.UTF_8),
                                    bMac.getBytes(StandardCharsets.UTF_8))) {
                        return new CheckpointSnapshot(null, primary,
                                "Checkpoint fork detected at #" + cp.getSeq() + " (headMac mismatch across stores)");
                    }
                }
            }
            if (highest == null || cp.getSeq() > highest.getSeq()) {
                highest = cp;
            }
        }
        return new CheckpointSnapshot(highest, primary, null);
    }

    private static void upsertMonotonic(MongoTemplate template, LedgerCheckpoint candidate) {
        Query q = Query.query(Criteria.where("_id").is(LedgerCheckpoint.PRIMARY_ID)
                .orOperator(
                        Criteria.where("seq").lt(candidate.getSeq()),
                        Criteria.where("seq").exists(false)));
        Update u = new Update()
                .set("seq", candidate.getSeq())
                .set("headMac", candidate.getHeadMac())
                .set("at", candidate.getAt())
                .set("checkpointMac", candidate.getCheckpointMac());
        UpdateResult res = template.updateFirst(q, u, LedgerCheckpoint.class);
        if (res.getMatchedCount() == 0L) {
            LedgerCheckpoint existing = template.findById(LedgerCheckpoint.PRIMARY_ID, LedgerCheckpoint.class);
            if (existing == null) {
                template.upsert(Query.query(Criteria.where("_id").is(LedgerCheckpoint.PRIMARY_ID)), u,
                        LedgerCheckpoint.class);
            }
        }
    }

    private void writeMonotonicFile(LedgerCheckpoint candidate) throws IOException {
        LedgerCheckpoint current = null;
        if (Files.exists(externalFile)) {
            current = readFileCheckpoint();
        }
        if (current != null && ledgerMac.matchesCheckpoint(current) && current.getSeq() >= candidate.getSeq()) {
            return;
        }
        Path parent = externalFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String line = candidate.getSeq() + "|"
                + candidate.getHeadMac() + "|"
                + candidate.getAt().toEpochMilli() + "|"
                + candidate.getCheckpointMac() + "\n";
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), "tv-cp-", ".tmp");
        try {
            Files.writeString(tmp, line, StandardCharsets.UTF_8);
            try {
                Files.move(tmp, externalFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmp, externalFile, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private LedgerCheckpoint readFileCheckpoint() throws IOException {
        if (!Files.exists(externalFile)) {
            return null;
        }
        String raw = Files.readString(externalFile, StandardCharsets.UTF_8).trim();
        if (raw.isEmpty()) {
            return null;
        }
        String[] parts = raw.split("\\|", -1);
        if (parts.length != 4) {
            throw new IllegalStateException("Malformed external checkpoint format");
        }
        return new LedgerCheckpoint(
                LedgerCheckpoint.PRIMARY_ID,
                Long.parseLong(parts[0]),
                parts[1],
                Instant.ofEpochMilli(Long.parseLong(parts[2])),
                parts[3]);
    }

    public record CheckpointSnapshot(
            LedgerCheckpoint checkpoint,
            LedgerCheckpoint primary,
            String error) {
    }
}
