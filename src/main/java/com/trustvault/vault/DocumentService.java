package com.trustvault.vault;

import com.trustvault.access.AccessGrant;
import com.trustvault.access.Capability;
import com.trustvault.access.Decision;
import com.trustvault.access.Gatekeeper;
import com.trustvault.access.GrantRepository;
import com.trustvault.access.GrantStatus;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.exception.DocumentNotFoundException;
import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.common.exception.LedgerUnavailableException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.config.VaultProperties;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import com.trustvault.vault.PreviewRenderer.PreviewPayload;
import com.trustvault.vault.UploadInspector.InspectedUpload;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

/**
 * Orchestrates private document uploads, listings, rename, metadata, previews, downloads,
 * Trash lifecycle (soft delete, restore, permanent delete, retention), and account cleanup.
 * Every user-facing document lookup routes through Gatekeeper or strict owner checks.
 */
@Service
public class DocumentService {

    private final DocumentRepository documentRepository;
    private final GrantRepository grantRepository;
    private final StarredRepository starredRepository;
    private final FileStore fileStore;
    private final UploadInspector uploadInspector;
    private final PreviewRenderer previewRenderer;
    private final Gatekeeper gatekeeper;
    private final AuditLedger auditLedger;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;
    private final int trashRetentionDays;

    public DocumentService(
            DocumentRepository documentRepository,
            GrantRepository grantRepository,
            StarredRepository starredRepository,
            FileStore fileStore,
            UploadInspector uploadInspector,
            PreviewRenderer previewRenderer,
            Gatekeeper gatekeeper,
            AuditLedger auditLedger,
            MongoTransactionManager transactionManager,
            VaultProperties properties,
            Clock clock) {
        this.documentRepository = documentRepository;
        this.grantRepository = grantRepository;
        this.starredRepository = starredRepository;
        this.fileStore = fileStore;
        this.uploadInspector = uploadInspector;
        this.previewRenderer = previewRenderer;
        this.gatekeeper = gatekeeper;
        this.auditLedger = auditLedger;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.clock = clock;
        this.trashRetentionDays = properties.getTrash().getRetentionDays();
    }

    public DocumentSummary upload(VaultPrincipal actor, MultipartFile file) {
        InspectedUpload inspected = uploadInspector.inspect(file);
        ObjectId gridFsId = fileStore.store(inspected.bytes(), inspected.fileName(), inspected.contentType());

        try {
            VaultDocument saved = auditLedger.runInTransaction(transactionTemplate, () -> {
                VaultDocument doc = new VaultDocument(
                        PublicIdGenerator.newDocumentId(),
                        actor.publicId(),
                        inspected.fileName(),
                        inspected.contentType(),
                        inspected.sizeBytes(),
                        inspected.sha256(),
                        gridFsId,
                        DocumentStatus.ACTIVE,
                        Instant.now(clock));
                VaultDocument inserted = documentRepository.insert(doc);
                auditLedger.appendInsideTransaction(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.UPLOAD,
                        inserted.getPublicId(),
                        inserted.getFileName(),
                        null,
                        inserted.getContentType() + " (" + inserted.getSizeBytes() + " bytes)",
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
                return inserted;
            });
            return DocumentSummary.from(saved);
        } catch (RuntimeException ex) {
            fileStore.delete(gridFsId);
            throw ex;
        }
    }

    public DocumentSummary rename(VaultPrincipal actor, String docPublicId, String rawNewName) {
        return auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only owner or ADMIN (MANAGE) may rename an active document.
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);
            String sanitized = UploadInspector.sanitizeFilename(rawNewName);
            String currentExt = extractExtension(doc.getFileName());
            String nextExt = extractExtension(sanitized);
            if (!currentExt.isEmpty() && !currentExt.equals(nextExt)) {
                throw new InvalidUploadException("Renamed filename must keep the ." + currentExt + " file extension.");
            }
            String previousName = doc.getFileName();
            if (!previousName.equals(sanitized)) {
                doc.rename(sanitized, Instant.now(clock));
                documentRepository.save(doc);
                auditLedger.appendInsideTransaction(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.RENAME,
                        doc.getPublicId(),
                        sanitized,
                        null,
                        previousName + "->" + sanitized,
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
            }
            return DocumentSummary.from(doc);
        });
    }

    public List<DocumentSummary> listOwned(VaultPrincipal actor) {
        return documentRepository
                .findByOwnerIdAndStatusOrderByCreatedAtDesc(actor.publicId(), DocumentStatus.ACTIVE)
                .stream()
                .map(DocumentSummary::from)
                .toList();
    }

    public List<TrashedDocumentSummary> listTrashed(VaultPrincipal actor) {
        purgeExpiredTrashForOwner(actor);
        return documentRepository
                .findByOwnerIdAndStatusOrderByTrashedAtDesc(actor.publicId(), DocumentStatus.TRASHED)
                .stream()
                .map(doc -> new TrashedDocumentSummary(
                        doc.getPublicId(),
                        doc.getFileName(),
                        doc.getContentType(),
                        doc.getSizeBytes(),
                        doc.getTrashedAt(),
                        doc.getPurgeAfter()))
                .toList();
    }

    public List<String> listAllOwnedDocumentIds(VaultPrincipal actor) {
        return documentRepository.findByOwnerId(actor.publicId())
                .stream()
                .map(VaultDocument::getPublicId)
                .toList();
    }

    public OwnedSnapshot getOwnedSnapshot(VaultPrincipal actor) {
        List<VaultDocument> allOwned = documentRepository.findByOwnerId(actor.publicId());
        int activeCount = 0;
        int trashedCount = 0;
        long activeStorageBytes = 0L;
        for (VaultDocument doc : allOwned) {
            if (doc.getStatus() == DocumentStatus.ACTIVE) {
                activeCount++;
                activeStorageBytes += doc.getSizeBytes();
            } else if (doc.getStatus() == DocumentStatus.TRASHED) {
                trashedCount++;
            }
        }
        List<String> allIds = allOwned.stream()
                .map(VaultDocument::getPublicId)
                .toList();
        return new OwnedSnapshot(activeCount, trashedCount, activeStorageBytes, allIds);
    }

    public long countActiveDocuments() {
        return documentRepository.countByStatus(DocumentStatus.ACTIVE);
    }

    public Decision getMetadata(VaultPrincipal actor, String docPublicId) {
        // AUTHZ: Every metadata access passes through Gatekeeper.
        return gatekeeper.evaluate(actor, docPublicId, Capability.VIEW);
    }

    public ViewResult viewPreview(VaultPrincipal actor, String docPublicId) {
        // AUTHZ: VIEW requires at least Capability.VIEW via Gatekeeper (never returns original bytes).
        Decision decision = gatekeeper.evaluate(actor, docPublicId, Capability.VIEW);
        VaultDocument doc = decision.document();

        // G5: Fail closed (503) if VIEW ledger append fails before reading or rendering any bytes.
        try {
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.VIEW,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "preview",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        } catch (RuntimeException ex) {
            throw new LedgerUnavailableException("Audit ledger unavailable; preview refused.", ex);
        }

        byte[] bytes;
        try (InputStream in = fileStore.openStream(doc.getGridFsId())) {
            bytes = in.readAllBytes();
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to read stored document for preview", ex);
        }

        PreviewPayload preview = previewRenderer.render(doc, bytes, actor.email());
        return new ViewResult(decision, preview);
    }

    public DownloadPayload prepareDownload(VaultPrincipal actor, String docPublicId) {
        // AUTHZ: DOWNLOAD requires Capability.DOWNLOAD via Gatekeeper (VIEW-only grantees get 403).
        VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.DOWNLOAD);

        // G5: Fail closed (503) if DOWNLOAD ledger append fails before streaming any bytes.
        try {
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.DOWNLOAD,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "download",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        } catch (RuntimeException ex) {
            throw new LedgerUnavailableException("Audit ledger unavailable; download refused.", ex);
        }

        StreamingResponseBody body = outputStream -> {
            try (InputStream in = fileStore.openStream(doc.getGridFsId())) {
                in.transferTo(outputStream);
                outputStream.flush();
            }
        };

        String encodedName = encodeRfc5987(doc.getFileName());
        return new DownloadPayload(doc.getFileName(), encodedName, doc.getSizeBytes(), body);
    }

    /**
     * Soft-deletes an active document into Trash, revoking all active shares atomically
     * while preserving GridFS bytes so the owner can restore it within the retention window.
     */
    public void moveToTrash(VaultPrincipal actor, String docPublicId) {
        auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only owner or ADMIN (MANAGE) may move a document to Trash (recipients -> 403).
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);
            Instant now = Instant.now(clock);
            Instant purgeAfter = now.plus(Duration.ofDays(trashRetentionDays));

            int revokedCount = revokeActiveGrantsInsideTx(docPublicId, actor.publicId(), now);
            doc.markTrashed(actor.publicId(), now, purgeAfter);
            documentRepository.save(doc);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.TRASH,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "revoked_grants=" + revokedCount + ",retention_days=" + trashRetentionDays,
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return null;
        });
    }

    /**
     * Restores a trashed document back to ACTIVE for its owner. Never restores previously revoked shares.
     */
    public DocumentSummary restoreFromTrash(VaultPrincipal actor, String docPublicId) {
        return auditLedger.runInTransaction(transactionTemplate, () -> {
            if (actor == null || !PublicIdGenerator.isValidDocumentId(docPublicId)) {
                denyTrashAccess(actor, docPublicId, "malformed_or_unauth_restore");
                throw new DocumentNotFoundException();
            }
            VaultDocument doc = documentRepository.findByPublicId(docPublicId).orElse(null);
            // AUTHZ: Trash is strictly private to the document owner.
            if (doc == null || doc.getStatus() != DocumentStatus.TRASHED || !doc.getOwnerId().equals(actor.publicId())) {
                denyTrashAccess(actor, docPublicId, "trash_restore_denied");
                throw new DocumentNotFoundException();
            }
            doc.restore(Instant.now(clock));
            VaultDocument saved = documentRepository.save(doc);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.RESTORE,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "restored_without_shares",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return DocumentSummary.from(saved);
        });
    }

    /**
     * Permanently removes a document from Trash (owner-only), clearing GridFS bytes, stars,
     * and grants while keeping an audit entry.
     */
    public void permanentlyDeleteFromTrash(VaultPrincipal actor, String docPublicId) {
        ObjectId gridFsId = auditLedger.runInTransaction(transactionTemplate, () -> {
            if (actor == null || !PublicIdGenerator.isValidDocumentId(docPublicId)) {
                denyTrashAccess(actor, docPublicId, "malformed_or_unauth_purge");
                throw new DocumentNotFoundException();
            }
            VaultDocument doc = documentRepository.findByPublicId(docPublicId).orElse(null);
            // AUTHZ: Only the owner may permanently purge their trashed document.
            if (doc == null || doc.getStatus() != DocumentStatus.TRASHED || !doc.getOwnerId().equals(actor.publicId())) {
                denyTrashAccess(actor, docPublicId, "trash_purge_denied");
                throw new DocumentNotFoundException();
            }
            Instant now = Instant.now(clock);
            revokeActiveGrantsInsideTx(docPublicId, actor.publicId(), now);
            starredRepository.deleteByDocumentId(docPublicId);
            doc.markDeleted(now);
            documentRepository.save(doc);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.PERMANENT_DELETE,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "permanent_delete_from_trash",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return doc.getGridFsId();
        });

        fileStore.delete(gridFsId);
    }

    public void delete(VaultPrincipal actor, String docPublicId) {
        ObjectId gridFsId = auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only owner or ADMIN (MANAGE) may delete a document.
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);
            Instant now = Instant.now(clock);
            revokeActiveGrantsInsideTx(docPublicId, actor.publicId(), now);
            starredRepository.deleteByDocumentId(docPublicId);
            doc.markDeleted(now);
            documentRepository.save(doc);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.DELETE,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "permanent_delete",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return doc.getGridFsId();
        });

        // Delete GridFS binary after transaction commit so rollback leaves bytes intact.
        fileStore.delete(gridFsId);
    }

    public void purgeAllOwnedByAccount(String ownerId) {
        List<VaultDocument> owned = documentRepository.findByOwnerId(ownerId);
        List<ObjectId> gridFsIds = owned.stream()
                .map(VaultDocument::getGridFsId)
                .filter(id -> id != null)
                .toList();
        for (VaultDocument doc : owned) {
            starredRepository.deleteByDocumentId(doc.getPublicId());
        }
        starredRepository.deleteByUserId(ownerId);
        documentRepository.deleteByOwnerId(ownerId);
        for (ObjectId gridFsId : gridFsIds) {
            fileStore.delete(gridFsId);
        }
    }

    private void purgeExpiredTrashForOwner(VaultPrincipal actor) {
        Instant now = Instant.now(clock);
        List<VaultDocument> expired = documentRepository
                .findByOwnerIdAndStatusAndPurgeAfterLessThanEqual(actor.publicId(), DocumentStatus.TRASHED, now);
        for (VaultDocument expiredDoc : expired) {
            ObjectId gridFsId = auditLedger.runInTransaction(transactionTemplate, () -> {
                VaultDocument fresh = documentRepository.findByPublicId(expiredDoc.getPublicId()).orElse(null);
                if (fresh == null || fresh.getStatus() != DocumentStatus.TRASHED) {
                    return null;
                }
                starredRepository.deleteByDocumentId(fresh.getPublicId());
                fresh.markDeleted(now);
                documentRepository.save(fresh);
                auditLedger.appendInsideTransaction(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.PERMANENT_DELETE,
                        fresh.getPublicId(),
                        fresh.getFileName(),
                        null,
                        "retention_expired",
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
                return fresh.getGridFsId();
            });
            if (gridFsId != null) {
                fileStore.delete(gridFsId);
            }
        }
    }

    private int revokeActiveGrantsInsideTx(String docPublicId, String actorId, Instant now) {
        List<AccessGrant> activeGrants = grantRepository
                .findByDocumentIdAndStatusOrderByGrantedAtDesc(docPublicId, GrantStatus.ACTIVE);
        for (AccessGrant grant : activeGrants) {
            grant.revoke(actorId, now);
            grantRepository.save(grant);
        }
        return activeGrants.size();
    }

    private void denyTrashAccess(VaultPrincipal actor, String docPublicId, String reason) {
        if (actor != null) {
            auditLedger.appendIsolated(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.ACCESS_DENIED,
                    PublicIdGenerator.isValidDocumentId(docPublicId) ? docPublicId : null,
                    null,
                    null,
                    "TRASH:" + reason,
                    LedgerOutcome.DENIED,
                    ClientIpResolver.currentIp()));
        }
    }

    private static String extractExtension(String filename) {
        if (filename == null) {
            return "";
        }
        int dot = filename.lastIndexOf('.');
        if (dot <= 0 || dot == filename.length() - 1) {
            return "";
        }
        return filename.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    public static String encodeRfc5987(String filename) {
        String safe = filename == null ? "download" : filename.replaceAll("[\\p{Cntrl}\"/\\\\]", "_");
        return URLEncoder.encode(safe, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public record OwnedSnapshot(
            int activeCount,
            int trashedCount,
            long activeStorageBytes,
            List<String> allDocumentIds) {
    }

    public record TrashedDocumentSummary(
            String publicId,
            String fileName,
            String contentType,
            long sizeBytes,
            Instant trashedAt,
            Instant purgeAfter
    ) {
    }

    public record ViewResult(Decision decision, PreviewPayload preview) {
    }

    public record DownloadPayload(
            String fileName,
            String encodedFileName,
            long sizeBytes,
            StreamingResponseBody body
    ) {
    }
}
