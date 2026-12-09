package com.trustvault.vault;

import com.trustvault.access.Capability;
import com.trustvault.access.Decision;
import com.trustvault.access.Gatekeeper;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.exception.LedgerUnavailableException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.common.util.PublicIdGenerator;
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
import java.time.Instant;
import java.util.List;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

/**
 * Orchestrates private document uploads, listings, metadata, previews, downloads, and deletion.
 * Every user-facing document lookup routes through Gatekeeper.
 */
@Service
public class DocumentService {

    private final DocumentRepository documentRepository;
    private final FileStore fileStore;
    private final UploadInspector uploadInspector;
    private final PreviewRenderer previewRenderer;
    private final Gatekeeper gatekeeper;
    private final AuditLedger auditLedger;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    public DocumentService(
            DocumentRepository documentRepository,
            FileStore fileStore,
            UploadInspector uploadInspector,
            PreviewRenderer previewRenderer,
            Gatekeeper gatekeeper,
            AuditLedger auditLedger,
            MongoTransactionManager transactionManager,
            Clock clock) {
        this.documentRepository = documentRepository;
        this.fileStore = fileStore;
        this.uploadInspector = uploadInspector;
        this.previewRenderer = previewRenderer;
        this.gatekeeper = gatekeeper;
        this.auditLedger = auditLedger;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.clock = clock;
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

    public List<DocumentSummary> listOwned(VaultPrincipal actor) {
        return documentRepository
                .findByOwnerIdAndStatusOrderByCreatedAtDesc(actor.publicId(), DocumentStatus.ACTIVE)
                .stream()
                .map(DocumentSummary::from)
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
        long activeStorageBytes = 0L;
        for (VaultDocument doc : allOwned) {
            if (doc.getStatus() == DocumentStatus.ACTIVE) {
                activeCount++;
                activeStorageBytes += doc.getSizeBytes();
            }
        }
        List<String> allIds = allOwned.stream()
                .map(VaultDocument::getPublicId)
                .toList();
        return new OwnedSnapshot(activeCount, activeStorageBytes, allIds);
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

    public void delete(VaultPrincipal actor, String docPublicId) {
        ObjectId gridFsId = auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only owner or ADMIN (MANAGE) may delete a document.
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);
            doc.markDeleted(Instant.now(clock));
            documentRepository.save(doc);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.DELETE,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "soft_delete",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return doc.getGridFsId();
        });

        // Delete GridFS binary after transaction commit so rollback leaves bytes intact.
        fileStore.delete(gridFsId);
    }

    public static String encodeRfc5987(String filename) {
        String safe = filename == null ? "download" : filename.replaceAll("[\\p{Cntrl}\"/\\\\]", "_");
        return URLEncoder.encode(safe, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public record OwnedSnapshot(int activeCount, long activeStorageBytes, List<String> allDocumentIds) {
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
