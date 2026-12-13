package com.trustvault.web.ui;

import com.trustvault.access.Capability;
import com.trustvault.access.Gatekeeper;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.dto.LedgerEventSummary;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerVerificationResult;
import com.trustvault.vault.DashboardService;
import com.trustvault.vault.DocumentService;
import com.trustvault.vault.VaultDocument;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * UI routes for document audit trails (/d/{docId}/trail), owner activity (/activity),
 * and admin full-ledger inspection + verification (/admin/ledger).
 */
@Controller
public class ActivityAndLedgerUiController {

    private final Gatekeeper gatekeeper;
    private final DocumentService documentService;
    private final DashboardService dashboardService;
    private final AuditLedger auditLedger;

    public ActivityAndLedgerUiController(
            Gatekeeper gatekeeper,
            DocumentService documentService,
            DashboardService dashboardService,
            AuditLedger auditLedger) {
        this.gatekeeper = gatekeeper;
        this.documentService = documentService;
        this.dashboardService = dashboardService;
        this.auditLedger = auditLedger;
    }

    @GetMapping("/d/{docId}/trail")
    public String documentTrail(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @RequestParam(defaultValue = "0") int page,
            Model model) {
        // AUTHZ: Only owner or ADMIN may view a document's audit trail (G4/T18).
        VaultDocument doc = gatekeeper.require(actor, docId, Capability.MANAGE);
        Page<LedgerEventSummary> events = auditLedger
                .readForDocument(docId, PageRequest.of(Math.max(page, 0), 25))
                .map(LedgerEventSummary::from);

        model.addAttribute("activeNav", "documents");
        model.addAttribute("pageTitle", "Document trail");
        model.addAttribute("doc", DocumentSummary.from(doc));
        model.addAttribute("eventsPage", events);
        return "documents/trail";
    }

    @GetMapping("/activity")
    public String myActivity(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam(required = false) LedgerAction action,
            @RequestParam(defaultValue = "0") int page,
            Model model) {
        // AUTHZ: Scope activity feed strictly to document IDs owned by the authenticated actor.
        List<String> ownedDocIds = documentService.listAllOwnedDocumentIds(actor);
        Page<LedgerEventSummary> events = auditLedger
                .readForDocuments(ownedDocIds, action, PageRequest.of(Math.max(page, 0), 25))
                .map(LedgerEventSummary::from);

        model.addAttribute("activeNav", "activity");
        model.addAttribute("pageTitle", "Activity");
        model.addAttribute("eventsPage", events);
        model.addAttribute("actions", LedgerAction.values());
        model.addAttribute("selectedAction", action);
        return "activity/index";
    }

    @GetMapping("/admin/ledger")
    public String adminLedger(
            @RequestParam(required = false) LedgerAction action,
            @RequestParam(defaultValue = "0") int page,
            Model model) {
        // AUTHZ: Route restricted to ROLE_ADMIN by SecurityConfig (/admin/**); audit metadata only.
        Page<LedgerEventSummary> events = auditLedger
                .readAll(action, PageRequest.of(Math.max(page, 0), 25))
                .map(LedgerEventSummary::from);
        if (!model.containsAttribute("verification")) {
            model.addAttribute("verification", auditLedger.verify());
        }
        model.addAttribute("activeNav", "ledger");
        model.addAttribute("pageTitle", "Audit ledger");
        model.addAttribute("adminMetrics", dashboardService.buildAdminMetrics());
        model.addAttribute("eventsPage", events);
        model.addAttribute("actions", LedgerAction.values());
        model.addAttribute("selectedAction", action);
        return "admin/ledger";
    }

    @PostMapping("/admin/ledger/verify")
    public String verifyAdminLedger(RedirectAttributes redirectAttributes) {
        LedgerVerificationResult result = auditLedger.verify();
        redirectAttributes.addFlashAttribute("verification", result);
        return "redirect:/admin/ledger";
    }
}
