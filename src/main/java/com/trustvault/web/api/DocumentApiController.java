package com.trustvault.web.api;

import com.trustvault.access.Decision;
import com.trustvault.access.SharingService;
import com.trustvault.common.dto.DocumentSummary;
import com.trustvault.common.dto.GrantSummary;
import com.trustvault.common.dto.ShareRequest;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentService;
import com.trustvault.vault.DocumentService.DownloadPayload;
import com.trustvault.vault.DocumentService.TrashedDocumentSummary;
import com.trustvault.vault.DocumentService.ViewResult;
import com.trustvault.vault.PreviewRenderer.PreviewKind;
import com.trustvault.vault.StarredService;
import com.trustvault.vault.StarredService.StarredItem;
import com.trustvault.web.ui.DocumentUiController;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

/**
 * JSON API routes for documents, previews, downloads, sharing grants, rename, starring, and Trash.
 * Calls the exact same services as UI controllers.
 */
@RestController
@RequestMapping("/api/documents")
public class DocumentApiController {

    private final DocumentService documentService;
    private final SharingService sharingService;
    private final StarredService starredService;

    public DocumentApiController(
            DocumentService documentService,
            SharingService sharingService,
            StarredService starredService) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.starredService = starredService;
    }

    @GetMapping
    public List<DocumentSummary> listOwned(@AuthenticationPrincipal VaultPrincipal actor) {
        return documentService.listOwned(actor);
    }

    @GetMapping("/starred")
    public List<StarredItem> listStarred(@AuthenticationPrincipal VaultPrincipal actor) {
        return starredService.listStarred(actor);
    }

    @GetMapping("/trash")
    public List<TrashedDocumentSummary> listTrash(@AuthenticationPrincipal VaultPrincipal actor) {
        return documentService.listTrashed(actor);
    }

    @PostMapping
    public ResponseEntity<DocumentSummary> upload(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam("file") MultipartFile file) {
        DocumentSummary created = documentService.upload(actor, file);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/{docId}")
    public DocumentSummary getMetadata(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        Decision decision = documentService.getMetadata(actor, docId);
        return DocumentSummary.from(decision.document());
    }

    @GetMapping("/{docId}/view")
    public ResponseEntity<PreviewApiResponse> viewPreview(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        ViewResult view = documentService.viewPreview(actor, docId);
        PreviewApiResponse body = new PreviewApiResponse(
                view.decision().document().getPublicId(),
                view.decision().document().getFileName(),
                view.decision().canDownload(),
                view.preview().kind(),
                view.preview().watermark(),
                view.preview().imageDataUris(),
                view.preview().escapedText(),
                view.preview().notice());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(body);
    }

    @GetMapping("/{docId}/download")
    public ResponseEntity<StreamingResponseBody> download(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        DownloadPayload payload = documentService.prepareDownload(actor, docId);
        return DocumentUiController.buildDownloadResponse(payload);
    }

    @PostMapping("/{docId}/rename")
    public DocumentSummary rename(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @RequestBody RenameRequest body) {
        return documentService.rename(actor, docId, body != null ? body.fileName() : "");
    }

    @PostMapping("/{docId}/star")
    public Map<String, Object> star(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        starredService.star(actor, docId);
        return Map.of("documentId", docId, "starred", true);
    }

    @DeleteMapping("/{docId}/star")
    public ResponseEntity<Void> unstar(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        starredService.unstar(actor, docId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{docId}/trash")
    public ResponseEntity<Void> moveToTrash(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        documentService.moveToTrash(actor, docId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{docId}/restore")
    public DocumentSummary restoreFromTrash(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        return documentService.restoreFromTrash(actor, docId);
    }

    @DeleteMapping("/{docId}/purge")
    public ResponseEntity<Void> purgeFromTrash(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        documentService.permanentlyDeleteFromTrash(actor, docId);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/{docId}/grants")
    public List<GrantSummary> listGrants(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        return sharingService.listGrants(actor, docId);
    }

    @PostMapping("/{docId}/grants")
    public ResponseEntity<GrantSummary> share(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @Valid @RequestBody ShareRequest request) {
        GrantSummary grant = sharingService.share(actor, docId, request);
        return ResponseEntity.status(HttpStatus.CREATED).body(grant);
    }

    @DeleteMapping("/{docId}/grants/{userId}")
    public ResponseEntity<Void> revoke(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId,
            @PathVariable String userId) {
        sharingService.revoke(actor, docId, userId);
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/{docId}")
    public ResponseEntity<Void> delete(
            @AuthenticationPrincipal VaultPrincipal actor,
            @PathVariable String docId) {
        documentService.delete(actor, docId);
        return ResponseEntity.noContent().build();
    }

    public record RenameRequest(String fileName) {
    }

    public record PreviewApiResponse(
            String documentId,
            String fileName,
            boolean canDownload,
            PreviewKind kind,
            String watermark,
            List<String> imageDataUris,
            String escapedText,
            String notice
    ) {
    }
}
