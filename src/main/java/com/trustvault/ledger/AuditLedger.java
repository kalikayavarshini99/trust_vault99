package com.trustvault.ledger;

import com.mongodb.MongoException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.dao.UncategorizedDataAccessException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Append-only tamper-evident audit ledger backed exclusively by MongoTemplate.insert.
 * Never extends MongoRepository or CrudRepository and exposes no update, delete, or save methods.
 */
@Service
public class AuditLedger {

    public static final int MAX_RETRIES = 6;

    private final MongoTemplate mongoTemplate;
    private final LedgerMac ledgerMac;
    private final LedgerVerifier ledgerVerifier;
    private final LedgerCheckpointStore checkpointStore;
    private final Clock clock;
    private final TransactionTemplate requiresNewTx;
    private final ReentrantLock appendLock = new ReentrantLock(true);
    private final ThreadLocal<LedgerEvent> pendingTxEvent = new ThreadLocal<>();

    public AuditLedger(
            MongoTemplate mongoTemplate,
            LedgerMac ledgerMac,
            LedgerVerifier ledgerVerifier,
            LedgerCheckpointStore checkpointStore,
            MongoTransactionManager transactionManager,
            Clock clock) {
        this.mongoTemplate = mongoTemplate;
        this.ledgerMac = ledgerMac;
        this.ledgerVerifier = ledgerVerifier;
        this.checkpointStore = checkpointStore;
        this.clock = clock;
        this.requiresNewTx = new TransactionTemplate(transactionManager);
        this.requiresNewTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public void initGenesisIfAbsent() {
        appendLock.lock();
        try {
            boolean exists = mongoTemplate.exists(
                    Query.query(Criteria.where("seq").is(0L)),
                    LedgerEvent.class);
            if (exists) {
                return;
            }
            Instant now = Instant.now(clock).truncatedTo(ChronoUnit.MILLIS);
            String mac = ledgerMac.compute(
                    0L, now, "system", "system@trustvault.local",
                    LedgerAction.USER_REGISTERED, null, null, null,
                    "genesis", LedgerOutcome.ALLOWED, "127.0.0.1", LedgerMac.GENESIS_PREV_MAC);
            LedgerEvent genesis = new LedgerEvent(
                    0L, now, "system", "system@trustvault.local",
                    LedgerAction.USER_REGISTERED, null, null, null,
                    "genesis", LedgerOutcome.ALLOWED, "127.0.0.1", LedgerMac.GENESIS_PREV_MAC, mac);
            LedgerEvent inserted = mongoTemplate.insert(genesis);
            checkpointStore.seedIfAbsent(inserted);
        } finally {
            appendLock.unlock();
        }
    }

    public <T> T runInTransaction(TransactionTemplate txTemplate, Supplier<T> action) {
        appendLock.lock();
        try {
            LedgerEvent[] committedHolder = new LedgerEvent[1];
            T result = withRetry(() -> {
                committedHolder[0] = null;
                pendingTxEvent.remove();
                try {
                    T txResult = txTemplate.execute(status -> action.get());
                    committedHolder[0] = pendingTxEvent.get();
                    return txResult;
                } finally {
                    pendingTxEvent.remove();
                }
            });
            if (committedHolder[0] != null) {
                checkpointStore.recordExternal(committedHolder[0]);
            }
            return result;
        } finally {
            appendLock.unlock();
        }
    }

    public LedgerEvent append(LedgerEntry entry) {
        appendLock.lock();
        try {
            LedgerEvent saved = withRetry(() -> requiresNewTx.execute(status -> insertNextEvent(entry)));
            checkpointStore.recordExternal(saved);
            return saved;
        } finally {
            appendLock.unlock();
        }
    }

    public LedgerEvent appendInsideTransaction(LedgerEntry entry) {
        LedgerEvent saved = insertNextEvent(entry);
        pendingTxEvent.set(saved);
        return saved;
    }

    public LedgerEvent appendIsolated(LedgerEntry entry) {
        appendLock.lock();
        try {
            LedgerEvent saved = withRetry(() -> requiresNewTx.execute(status -> insertNextEvent(entry)));
            checkpointStore.recordExternal(saved);
            return saved;
        } finally {
            appendLock.unlock();
        }
    }

    public Page<LedgerEvent> readForDocument(String docPublicId, Pageable pageable) {
        Criteria criteria = Criteria.where("documentId").is(docPublicId);
        return pagedQuery(criteria, pageable);
    }

    public Page<LedgerEvent> readForDocuments(
            Collection<String> docPublicIds,
            LedgerAction actionFilter,
            Pageable pageable) {
        if (docPublicIds == null || docPublicIds.isEmpty()) {
            return Page.empty(pageable);
        }
        Criteria criteria = Criteria.where("documentId").in(docPublicIds);
        if (actionFilter != null) {
            criteria = criteria.and("action").is(actionFilter);
        }
        return pagedQuery(criteria, pageable);
    }

    public Page<LedgerEvent> readAll(LedgerAction actionFilter, Pageable pageable) {
        Criteria criteria = new Criteria();
        if (actionFilter != null) {
            criteria = Criteria.where("action").is(actionFilter);
        }
        return pagedQuery(criteria, pageable);
    }

    public long countRecentForDocuments(Collection<String> docPublicIds, Instant since) {
        if (docPublicIds == null || docPublicIds.isEmpty()) {
            return 0L;
        }
        Criteria criteria = Criteria.where("documentId").in(docPublicIds)
                .and("at").gte(since);
        return mongoTemplate.count(Query.query(criteria), LedgerEvent.class);
    }

    public LedgerVerificationResult verify() {
        return ledgerVerifier.verify(mongoTemplate);
    }

    private LedgerEvent insertNextEvent(LedgerEntry entry) {
        Query latestQuery = new Query()
                .with(Sort.by(Sort.Direction.DESC, "seq"))
                .limit(1);
        LedgerEvent latest = mongoTemplate.findOne(latestQuery, LedgerEvent.class);
        if (latest == null) {
            throw new IllegalStateException("Ledger genesis event (#0) is missing.");
        }

        long nextSeq = latest.getSeq() + 1L;
        String prevMac = latest.getMac();
        Instant now = Instant.now(clock).truncatedTo(ChronoUnit.MILLIS);

        String mac = ledgerMac.compute(
                nextSeq,
                now,
                entry.actorId(),
                entry.actorEmail(),
                entry.action(),
                entry.documentId(),
                entry.documentName(),
                entry.subjectUserId(),
                entry.detail(),
                entry.outcome(),
                entry.ip(),
                prevMac);

        LedgerEvent event = new LedgerEvent(
                nextSeq,
                now,
                entry.actorId(),
                entry.actorEmail(),
                entry.action(),
                entry.documentId(),
                entry.documentName(),
                entry.subjectUserId(),
                entry.detail(),
                entry.outcome(),
                entry.ip(),
                prevMac,
                mac);

        LedgerEvent saved = mongoTemplate.insert(event);
        checkpointStore.anchorPrimaryInTransaction(mongoTemplate, saved);
        return saved;
    }

    private Page<LedgerEvent> pagedQuery(Criteria criteria, Pageable pageable) {
        Query pageQuery = Query.query(criteria)
                .with(Sort.by(Sort.Direction.DESC, "seq"))
                .with(pageable);
        List<LedgerEvent> rows = mongoTemplate.find(pageQuery, LedgerEvent.class);

        long total;
        if (pageable.getOffset() == 0 && rows.size() < pageable.getPageSize()) {
            total = rows.size();
        } else {
            total = mongoTemplate.count(Query.query(criteria), LedgerEvent.class);
        }
        return new PageImpl<>(rows, pageable, total);
    }

    private <T> T withRetry(Supplier<T> work) {
        RuntimeException lastError = null;
        for (int attempt = 1; attempt <= MAX_RETRIES; attempt++) {
            try {
                return work.get();
            } catch (DuplicateKeyException | TransientDataAccessException | MongoException | UncategorizedDataAccessException ex) {
                if (ex instanceof UncategorizedDataAccessException && !hasRetryableMongoCause(ex)) {
                    throw ex;
                }
                lastError = ex;
                if (attempt < MAX_RETRIES) {
                    try {
                        Thread.sleep(ThreadLocalRandom.current().nextInt(5, 21));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw ex;
                    }
                }
            }
        }
        throw lastError;
    }

    private static boolean hasRetryableMongoCause(Throwable error) {
        Throwable cur = error;
        while (cur != null) {
            if (cur instanceof MongoException mongoEx
                    && (mongoEx.hasErrorLabel(MongoException.TRANSIENT_TRANSACTION_ERROR_LABEL)
                            || mongoEx.getCode() == 112
                            || mongoEx.getCode() == 11000)) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }
}
