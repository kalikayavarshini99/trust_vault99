package com.trustvault.access;

import com.trustvault.common.exception.DocumentNotFoundException;
import com.trustvault.common.exception.ForbiddenAccessException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import com.trustvault.vault.DocumentRepository;
import com.trustvault.vault.DocumentStatus;
import com.trustvault.vault.VaultDocument;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Single centralized authorization authority for all document access across UI and API.
 * Queries MongoDB freshly on every call with zero permission caching.
 */
@Service
public class Gatekeeper {

    private static final Logger log = LoggerFactory.getLogger(Gatekeeper.class);

    private final DocumentRepository documentRepository;
    private final GrantRepository grantRepository;
    private final AuditLedger auditLedger;

    public Gatekeeper(
            DocumentRepository documentRepository,
            GrantRepository grantRepository,
            AuditLedger auditLedger) {
        this.documentRepository = documentRepository;
        this.grantRepository = grantRepository;
        this.auditLedger = auditLedger;
    }

    /**
     * Enforces the TrustVault authorization truth table and returns the active document or throws 404/403.
     */
    public VaultDocument require(VaultPrincipal actor, String docPublicId, Capability required) {
        return evaluate(actor, docPublicId, required).document();
    }

    /**
     * Evaluates the actor's relationship and returns a Decision with effective UI/API flags,
     * or throws 404/403 if the requested capability is denied.
     */
    public Decision evaluate(VaultPrincipal actor, String docPublicId, Capability required) {
        // AUTHZ: Reject unauthenticated actors immediately (deny by default).
        if (actor == null) {
            throw new DocumentNotFoundException();
        }

        // AUTHZ: Validate public ID format before querying MongoDB; malformed IDs yield uniform 404.
        if (!PublicIdGenerator.isValidDocumentId(docPublicId)) {
            denyNotFound(actor, null, null, required, "malformed_doc_id");
            throw new DocumentNotFoundException();
        }

        // AUTHZ: Load document freshly from MongoDB; missing or DELETED documents yield uniform 404.
        VaultDocument doc = documentRepository.findByPublicId(docPublicId).orElse(null);
        if (doc == null || doc.getStatus() != DocumentStatus.ACTIVE) {
            denyNotFound(actor, docPublicId, doc != null ? doc.getFileName() : null, required, "missing_or_deleted");
            throw new DocumentNotFoundException();
        }

        // AUTHZ: Document owner possesses full capabilities: VIEW, DOWNLOAD, MANAGE.
        if (doc.getOwnerId().equals(actor.publicId())) {
            return new Decision(doc, true, null, true);
        }

        // AUTHZ: Load active grant freshly from MongoDB; REVOKED grants yield zero privileges.
        AccessGrant activeGrant = grantRepository
                .findByDocumentIdAndGranteeIdAndStatus(docPublicId, actor.publicId(), GrantStatus.ACTIVE)
                .orElse(null);

        if (activeGrant != null) {
            GrantLevel level = activeGrant.getLevel();
            // AUTHZ: Active DOWNLOAD grantee may VIEW and DOWNLOAD, or ADMIN may MANAGE, else 403.
            if (level == GrantLevel.DOWNLOAD) {
                if (required == Capability.VIEW || required == Capability.DOWNLOAD) {
                    return new Decision(doc, false, level, actor.isAdmin());
                }
                if (actor.isAdmin() && required == Capability.MANAGE) {
                    return new Decision(doc, false, level, true);
                }
                denyForbidden(actor, doc, required, "insufficient_grant_download_cannot_manage");
                throw new ForbiddenAccessException();
            }

            // AUTHZ: Active VIEW grantee may VIEW only (never DOWNLOAD or MANAGE -> 403).
            if (level == GrantLevel.VIEW) {
                if (required == Capability.VIEW) {
                    return new Decision(doc, false, level, actor.isAdmin());
                }
                if (actor.isAdmin() && required == Capability.MANAGE) {
                    return new Decision(doc, false, level, true);
                }
                denyForbidden(actor, doc, required, "insufficient_grant_view_only");
                throw new ForbiddenAccessException();
            }
        }

        // AUTHZ: Non-owner ADMIN without an active grant may MANAGE only, never VIEW/DOWNLOAD (least privilege).
        if (actor.isAdmin()) {
            if (required == Capability.MANAGE) {
                return new Decision(doc, false, null, true);
            }
            denyForbidden(actor, doc, required, "admin_content_access_denied");
            throw new ForbiddenAccessException();
        }

        // AUTHZ: Unrelated strangers and revoked grantees receive 404 identical to missing documents.
        denyNotFound(actor, docPublicId, doc.getFileName(), required, "no_relationship");
        throw new DocumentNotFoundException();
    }

    private void denyNotFound(
            VaultPrincipal actor,
            String validDocId,
            String docName,
            Capability required,
            String reason) {
        auditLedger.appendIsolated(new LedgerEntry(
                actor.publicId(),
                actor.email(),
                LedgerAction.ACCESS_DENIED,
                validDocId,
                docName,
                null,
                required.name() + ":" + reason,
                LedgerOutcome.DENIED,
                ClientIpResolver.currentIp()));
        log.warn("AUTHZ 404 actor={} doc={} cap={} reason={}",
                actor.publicId(), validDocId, required, reason);
    }

    private void denyForbidden(
            VaultPrincipal actor,
            VaultDocument doc,
            Capability required,
            String reason) {
        auditLedger.appendIsolated(new LedgerEntry(
                actor.publicId(),
                actor.email(),
                LedgerAction.ACCESS_DENIED,
                doc.getPublicId(),
                doc.getFileName(),
                null,
                required.name() + ":" + reason,
                LedgerOutcome.DENIED,
                ClientIpResolver.currentIp()));
        log.warn("AUTHZ 403 actor={} doc={} cap={} reason={}",
                actor.publicId(), doc.getPublicId(), required, reason);
    }
}
