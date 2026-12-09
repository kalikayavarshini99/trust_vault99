package com.trustvault.web.ui;

import com.trustvault.access.Decision;
import com.trustvault.access.SharingService;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.dto.LedgerEventSummary;
import com.trustvault.common.dto.ShareRequest;
import com.trustvault.common.exception.SharingException;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.vault.DocumentService;
import com.trustvault.vault.DocumentService.DownloadPayload;
import com.trustvault.vault.DocumentService.ViewResult;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Server-rendered UI routes for documents, previews, downloads, sharing, and revocation.
 */
@Controller
public class DocumentUiController {

    private final DocumentService documentService;
    private final SharingService sharingService;
    private final AuditLedger auditLedger;

    public DocumentUiController(
            DocumentService documentService,
            SharingService sharingService,
            AuditLedger auditLedger) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.auditLedger = auditLedger;
    }

    @GetMapping("/documents")
    public String myDocuments(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        List<DocumentSummary> docs = documentService.listOwned(actor);
        List<String> docIds = docs.stream().map(DocumentSummary::publicId).toList();
        Map<String, Long> grantCounts = sharingService.countActiveGrantsByDoc(docIds);
        model.addAttribute("activeNav", "documents");
        model.addAttribute("pageTitle", "My documents");
        model.addAttribute("documents", docs);
        model.addAttribute("grantCounts", grantCounts);
        return "documents/list";
    }

    @GetMapping("/shared")
    public String sharedWithMe(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        model.addAttribute("activeNav", "shared");
        model.addAttribute("pageTitle", "Shared with me");
        model.addAttribute("sharedDocs", sharingService.listSharedWithMe(actor));
        return "documents/shared";
    }

    @GetMapping("/upload")
    public String uploadPage(Model model) {
        model.addAttribute("activeNav", "upload");
        model.addAttribute("pageTitle", "Upload document");
        return "documents/upload";
    }

    @PostMapping("/upload")
    public String handleUpload(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("file") MultipartFile file) {
        DocumentSummary created = documentService.upload(actor, file);
        return "redirect:/d/" + created.publicId();
    }

    @GetMapping("/d/{docId}")
    public String documentDetail(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            Model model) {
        ViewResult view = documentService.viewPreview(actor, docId);
        Decision decision = view.decision();

        model.addAttribute("activeNav", decision.owner() ? "documents" : "shared");
        model.addAttribute("pageTitle", decision.document().getFileName());
        model.addAttribute("doc", DocumentSummary.from(decision.document()));
        model.addAttribute("preview", view.preview());
        model.addAttribute("isOwner", decision.owner());
        model.addAttribute("canDownload", decision.canDownload());
        model.addAttribute("canManage", decision.canManage());
        model.addAttribute("viewOnly", !decision.canDownload());
        if (decision.canManage()) {
            try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
                Future<?> grantsFuture = exec.submit(() -> sharingService.listGrants(actor, docId));
                Future<?> trailFuture = exec.submit(() -> auditLedger
                        .readForDocument(docId, PageRequest.of(0, 6))
                        .map(LedgerEventSummary::from)
                        .getContent());
                model.addAttribute("grants", grantsFuture.get());
                model.addAttribute("recentTrail", trailFuture.get());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while loading document details", ex);
            } catch (ExecutionException ex) {
                if (ex.getCause() instanceof RuntimeException runtime) {
                    throw runtime;
                }
                throw new IllegalStateException("Failed to load document details", ex.getCause());
            }
        }
        return "documents/detail";
    }

    @GetMapping("/d/{docId}/download")
    public ResponseEntity<StreamingResponseBody> downloadDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        DownloadPayload payload = documentService.prepareDownload(actor, docId);
        return buildDownloadResponse(payload);
    }

    @PostMapping("/d/{docId}/grants")
    public String shareDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @Valid @ModelAttribute ShareRequest shareRequest,
            BindingResult bindingResult,
            RedirectAttributes redirectAttributes) {
        if (bindingResult.hasErrors()) {
            redirectAttributes.addFlashAttribute("shareError", "Please enter a valid recipient email and level.");
            return "redirect:/d/" + docId;
        }
        try {
            sharingService.share(actor, docId, shareRequest);
            redirectAttributes.addFlashAttribute("shareSuccess", "Access updated.");
        } catch (SharingException ex) {
            redirectAttributes.addFlashAttribute("shareError", ex.getMessage());
        }
        return "redirect:/d/" + docId;
    }

    @PostMapping("/d/{docId}/grants/{userId}/revoke")
    public String revokeDocumentGrant(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @PathVariable String userId,
            RedirectAttributes redirectAttributes) {
        try {
            sharingService.revoke(actor, docId, userId);
            redirectAttributes.addFlashAttribute("shareSuccess", "Access revoked immediately.");
        } catch (SharingException ex) {
            redirectAttributes.addFlashAttribute("shareError", ex.getMessage());
        }
        return "redirect:/d/" + docId;
    }

    @PostMapping("/d/{docId}/delete")
    public String deleteDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        documentService.delete(actor, docId);
        return "redirect:/documents";
    }

    public static ResponseEntity<StreamingResponseBody> buildDownloadResponse(DownloadPayload payload) {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .contentLength(payload.sizeBytes())
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename*=UTF-8''" + payload.encodedFileName())
                .header("X-Content-Type-Options", "nosniff")
                .header("Accept-Ranges", "none")
                .body(payload.body());
    }
}
