package com.trustvault.vault;

import com.trustvault.access.AccessGrant;
import com.trustvault.access.Capability;
import com.trustvault.access.Gatekeeper;
import com.trustvault.access.GrantLevel;
import com.trustvault.access.GrantRepository;
import com.trustvault.access.GrantStatus;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

/**
 * Per-user Starred document management.
 * Starring never grants access; every star action goes through Gatekeeper.require(..., Capability.VIEW),
 * and listings filter strictly against currently active ownership or active grants.
 */
@Service
public class StarredService {

    private final StarredRepository starredRepository;
    private final DocumentRepository documentRepository;
    private final GrantRepository grantRepository;
    private final UserRepository userRepository;
    private final Gatekeeper gatekeeper;
    private final AuditLedger auditLedger;
    private final Clock clock;

    public StarredService(
            StarredRepository starredRepository,
            DocumentRepository documentRepository,
            GrantRepository grantRepository,
            UserRepository userRepository,
            Gatekeeper gatekeeper,
            AuditLedger auditLedger,
            Clock clock) {
        this.starredRepository = starredRepository;
        this.documentRepository = documentRepository;
        this.grantRepository = grantRepository;
        this.userRepository = userRepository;
        this.gatekeeper = gatekeeper;
        this.auditLedger = auditLedger;
        this.clock = clock;
    }

    public boolean toggleStar(VaultPrincipal actor, String docPublicId) {
        // AUTHZ: Only users who currently hold at least VIEW on the active document may star/unstar it.
        VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.VIEW);
        var existing = starredRepository.findByUserIdAndDocumentId(actor.publicId(), doc.getPublicId());
        if (existing.isPresent()) {
            starredRepository.deleteByUserIdAndDocumentId(actor.publicId(), doc.getPublicId());
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.UNSTAR,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "unstarred",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return false;
        }
        try {
            starredRepository.insert(new StarredDocument(actor.publicId(), doc.getPublicId(), Instant.now(clock)));
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.STAR,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "starred",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        } catch (DuplicateKeyException ignored) {
            // Concurrent star is already present
        }
        return true;
    }

    public void star(VaultPrincipal actor, String docPublicId) {
        VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.VIEW);
        if (starredRepository.findByUserIdAndDocumentId(actor.publicId(), doc.getPublicId()).isEmpty()) {
            try {
                starredRepository.insert(new StarredDocument(actor.publicId(), doc.getPublicId(), Instant.now(clock)));
                auditLedger.append(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.STAR,
                        doc.getPublicId(),
                        doc.getFileName(),
                        null,
                        "starred",
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
            } catch (DuplicateKeyException ignored) {
                // Idempotent concurrent star
            }
        }
    }

    public void unstar(VaultPrincipal actor, String docPublicId) {
        VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.VIEW);
        if (starredRepository.findByUserIdAndDocumentId(actor.publicId(), doc.getPublicId()).isPresent()) {
            starredRepository.deleteByUserIdAndDocumentId(actor.publicId(), doc.getPublicId());
            auditLedger.append(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.UNSTAR,
                    doc.getPublicId(),
                    doc.getFileName(),
                    null,
                    "unstarred",
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
        }
    }

    public boolean isStarred(VaultPrincipal actor, String docPublicId) {
        if (actor == null || !PublicIdGenerator.isValidDocumentId(docPublicId)) {
            return false;
        }
        return starredRepository.findByUserIdAndDocumentId(actor.publicId(), docPublicId).isPresent();
    }

    public Set<String> starredDocIds(VaultPrincipal actor) {
        if (actor == null) {
            return Set.of();
        }
        return starredRepository.findByUserIdOrderByStarredAtDesc(actor.publicId())
                .stream()
                .map(StarredDocument::getDocumentId)
                .collect(Collectors.toSet());
    }

    public List<StarredItem> listStarred(VaultPrincipal actor) {
        List<StarredDocument> markers = starredRepository.findByUserIdOrderByStarredAtDesc(actor.publicId());
        if (markers.isEmpty()) {
            return List.of();
        }

        List<String> docIds = markers.stream().map(StarredDocument::getDocumentId).distinct().toList();
        Map<String, VaultDocument> activeDocs = documentRepository
                .findByPublicIdInAndStatus(docIds, DocumentStatus.ACTIVE)
                .stream()
                .collect(Collectors.toMap(VaultDocument::getPublicId, Function.identity()));
        if (activeDocs.isEmpty()) {
            return List.of();
        }

        Map<String, AccessGrant> activeGrantsByDoc = grantRepository
                .findByGranteeIdAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE)
                .stream()
                .collect(Collectors.toMap(AccessGrant::getDocumentId, Function.identity(), (first, ignored) -> first));

        Collection<String> ownerIds = activeDocs.values().stream()
                .map(VaultDocument::getOwnerId)
                .distinct()
                .toList();
        Map<String, User> ownersById = userRepository.findByPublicIdIn(ownerIds).stream()
                .collect(Collectors.toMap(User::getPublicId, Function.identity(), (first, ignored) -> first));

        return markers.stream()
                .filter(marker -> {
                    VaultDocument doc = activeDocs.get(marker.getDocumentId());
                    if (doc == null) {
                        return false;
                    }
                    // AUTHZ: Only expose documents owned by actor OR backed by an ACTIVE grant (G1/G2).
                    return doc.getOwnerId().equals(actor.publicId())
                            || activeGrantsByDoc.containsKey(doc.getPublicId());
                })
                .map(marker -> {
                    VaultDocument doc = activeDocs.get(marker.getDocumentId());
                    boolean isOwner = doc.getOwnerId().equals(actor.publicId());
                    AccessGrant grant = activeGrantsByDoc.get(doc.getPublicId());
                    String accessLabel = isOwner ? "OWNER" : grant.getLevel().name();
                    boolean canDownload = isOwner || grant.getLevel() == GrantLevel.DOWNLOAD;
                    User owner = ownersById.get(doc.getOwnerId());
                    String ownerEmail = owner != null ? owner.getEmail() : "";
                    return new StarredItem(
                            doc.getPublicId(),
                            doc.getFileName(),
                            doc.getContentType(),
                            doc.getSizeBytes(),
                            doc.getUpdatedAt(),
                            marker.getStarredAt(),
                            isOwner,
                            canDownload,
                            accessLabel,
                            ownerEmail);
                })
                .toList();
    }

    public long countAccessibleStarred(VaultPrincipal actor) {
        return listStarred(actor).size();
    }

    public record StarredItem(
            String documentId,
            String fileName,
            String contentType,
            long sizeBytes,
            Instant updatedAt,
            Instant starredAt,
            boolean owner,
            boolean canDownload,
            String accessLabel,
            String ownerEmail
    ) {
    }
}
