package com.trustvault.web.ui;

import com.trustvault.access.Decision;
import com.trustvault.access.SharingService;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.dto.LedgerEventSummary;
import com.trustvault.common.dto.ShareRequest;
import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.common.exception.SharingException;
import com.trustvault.config.VaultProperties;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.vault.DocumentService;
import com.trustvault.vault.DocumentService.DownloadPayload;
import com.trustvault.vault.DocumentService.ViewResult;
import com.trustvault.vault.StarredService;
import jakarta.validation.Valid;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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
 * Server-rendered UI routes for documents, previews, downloads, sharing, revocation,
 * starring, Trash soft-delete/restore/purge, rename, and camera scan upload.
 */
@Controller
public class DocumentUiController {

    private final DocumentService documentService;
    private final SharingService sharingService;
    private final StarredService starredService;
    private final AuditLedger auditLedger;
    private final int trashRetentionDays;

    public DocumentUiController(
            DocumentService documentService,
            SharingService sharingService,
            StarredService starredService,
            AuditLedger auditLedger,
            VaultProperties properties) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.starredService = starredService;
        this.auditLedger = auditLedger;
        this.trashRetentionDays = properties.getTrash().getRetentionDays();
    }

    @GetMapping("/documents")
    public String myDocuments(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam(name = "q", required = false) String query,
            @RequestParam(name = "type", required = false) String typeFilter,
            @RequestParam(name = "sort", defaultValue = "newest") String sort,
            Model model) {
        List<DocumentSummary> docs = documentService.listOwned(actor);
        String trimmedQuery = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        String normalizedType = typeFilter == null ? "" : typeFilter.trim().toLowerCase(Locale.ROOT);

        List<DocumentSummary> filtered = docs.stream()
                .filter(d -> trimmedQuery.isEmpty() || d.fileName().toLowerCase(Locale.ROOT).contains(trimmedQuery))
                .filter(d -> normalizedType.isEmpty() || d.contentType().toLowerCase(Locale.ROOT).contains(normalizedType))
                .sorted(buildComparator(sort))
                .toList();

        List<String> docIds = filtered.stream().map(DocumentSummary::publicId).toList();
        Map<String, Long> grantCounts = sharingService.countActiveGrantsByDoc(docIds);
        Set<String> starredIds = starredService.starredDocIds(actor);

        model.addAttribute("activeNav", "documents");
        model.addAttribute("pageTitle", "My files");
        model.addAttribute("documents", filtered);
        model.addAttribute("grantCounts", grantCounts);
        model.addAttribute("starredIds", starredIds);
        model.addAttribute("searchQuery", query == null ? "" : query.trim());
        model.addAttribute("selectedType", typeFilter == null ? "" : typeFilter.trim());
        model.addAttribute("selectedSort", sort);
        return "documents/list";
    }

    @GetMapping("/shared")
    public String sharedWithMe(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        model.addAttribute("activeNav", "shared");
        model.addAttribute("pageTitle", "Shared with me");
        model.addAttribute("sharedDocs", sharingService.listSharedWithMe(actor));
        model.addAttribute("starredIds", starredService.starredDocIds(actor));
        return "documents/shared";
    }

    @GetMapping("/starred")
    public String starred(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        model.addAttribute("activeNav", "starred");
        model.addAttribute("pageTitle", "Starred");
        model.addAttribute("starredDocs", starredService.listStarred(actor));
        return "documents/starred";
    }

    @GetMapping("/trash")
    public String trash(@AuthenticationPrincipal VaultPrincipal actor, Model model) {
        model.addAttribute("activeNav", "trash");
        model.addAttribute("pageTitle", "Trash");
        model.addAttribute("trashedDocs", documentService.listTrashed(actor));
        model.addAttribute("retentionDays", trashRetentionDays);
        return "documents/trash";
    }

    @GetMapping("/upload")
    public String uploadPage(Model model) {
        model.addAttribute("activeNav", "upload");
        model.addAttribute("pageTitle", "Upload file");
        return "documents/upload";
    }

    @GetMapping("/camera")
    public String cameraPage(Model model) {
        model.addAttribute("activeNav", "camera");
        model.addAttribute("pageTitle", "Camera / Scan");
        return "documents/camera";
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
        model.addAttribute("starred", starredService.isStarred(actor, docId));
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

    @PostMapping("/d/{docId}/rename")
    public String renameDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @RequestParam("fileName") String fileName,
            @RequestParam(name = "next", defaultValue = "detail") String next,
            RedirectAttributes redirectAttributes) {
        try {
            documentService.rename(actor, docId, fileName);
            redirectAttributes.addFlashAttribute("shareSuccess", "Filename updated.");
        } catch (InvalidUploadException ex) {
            redirectAttributes.addFlashAttribute("shareError", ex.getMessage());
        }
        return "documents".equals(next) ? "redirect:/documents" : "redirect:/d/" + docId;
    }

    @PostMapping("/d/{docId}/star")
    public String toggleStarDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @RequestParam(name = "next", defaultValue = "detail") String next,
            RedirectAttributes redirectAttributes) {
        boolean starred = starredService.toggleStar(actor, docId);
        redirectAttributes.addFlashAttribute("shareSuccess", starred ? "Added to Starred." : "Removed from Starred.");
        return switch (next) {
            case "documents" -> "redirect:/documents";
            case "shared" -> "redirect:/shared";
            case "starred" -> "redirect:/starred";
            default -> "redirect:/d/" + docId;
        };
    }

    @PostMapping("/d/{docId}/trash")
    public String trashDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            RedirectAttributes redirectAttributes) {
        documentService.moveToTrash(actor, docId);
        redirectAttributes.addFlashAttribute(
                "vaultSuccess", "Document moved to Trash and all active shares were revoked.");
        return "redirect:/documents";
    }

    @PostMapping("/d/{docId}/restore")
    public String restoreDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            RedirectAttributes redirectAttributes) {
        documentService.restoreFromTrash(actor, docId);
        redirectAttributes.addFlashAttribute(
                "vaultSuccess", "Document restored to My files (previous shares remain revoked).");
        return "redirect:/trash";
    }

    @PostMapping("/d/{docId}/purge")
    public String permanentlyDeleteDocument(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            RedirectAttributes redirectAttributes) {
        documentService.permanentlyDeleteFromTrash(actor, docId);
        redirectAttributes.addFlashAttribute("vaultSuccess", "Document permanently deleted.");
        return "redirect:/trash";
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

    private static Comparator<DocumentSummary> buildComparator(String sort) {
        return switch (sort == null ? "newest" : sort) {
            case "name" -> Comparator.comparing(d -> d.fileName().toLowerCase(Locale.ROOT));
            case "size" -> Comparator.comparingLong(DocumentSummary::sizeBytes).reversed();
            case "modified" -> Comparator.comparing(DocumentSummary::updatedAt).reversed();
            default -> Comparator.comparing(DocumentSummary::createdAt).reversed();
        };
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
