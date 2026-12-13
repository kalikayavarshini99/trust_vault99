package com.trustvault.web.api;

import com.trustvault.access.Capability;
import com.trustvault.access.Gatekeeper;
import com.trustvault.common.dto.LedgerEventSummary;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerVerificationResult;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only JSON API routes for document audit trails and ADMIN ledger verification.
 * PUT, PATCH, and DELETE return 405 Method Not Allowed.
 */
@RestController
public class LedgerApiController {

    private final Gatekeeper gatekeeper;
    private final AuditLedger auditLedger;

    public LedgerApiController(Gatekeeper gatekeeper, AuditLedger auditLedger) {
        this.gatekeeper = gatekeeper;
        this.auditLedger = auditLedger;
    }

    @GetMapping("/api/documents/{docId}/events")
    public PagedEventsResponse documentEvents(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size) {
        // AUTHZ: Only owner or ADMIN may read a document's audit trail (G4/T18).
        gatekeeper.require(actor, docId, Capability.MANAGE);
        int boundedSize = Math.min(Math.max(size, 1), 100);
        Page<LedgerEventSummary> result = auditLedger
                .readForDocument(docId, PageRequest.of(Math.max(page, 0), boundedSize))
                .map(LedgerEventSummary::from);
        return new PagedEventsResponse(
                result.getContent(),
                result.getNumber(),
                result.getTotalPages(),
                result.getTotalElements());
    }

    @GetMapping("/api/admin/ledger")
    public PagedEventsResponse adminLedger(
            @RequestParam(required = false) LedgerAction action,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size) {
        // AUTHZ: Route restricted to ROLE_ADMIN by SecurityConfig (/api/admin/**); audit metadata only.
        int boundedSize = Math.min(Math.max(size, 1), 100);
        Page<LedgerEventSummary> result = auditLedger
                .readAll(action, PageRequest.of(Math.max(page, 0), boundedSize))
                .map(LedgerEventSummary::from);
        return new PagedEventsResponse(
                result.getContent(),
                result.getNumber(),
                result.getTotalPages(),
                result.getTotalElements());
    }

    @GetMapping("/api/admin/ledger/verify")
    public LedgerVerificationResult verifyLedger() {
        // AUTHZ: Route restricted to ROLE_ADMIN by SecurityConfig (/api/admin/**).
        return auditLedger.verify();
    }

    public record PagedEventsResponse(
            List<LedgerEventSummary> events,
            int page,
            int totalPages,
            long totalElements
    ) {
    }
}
