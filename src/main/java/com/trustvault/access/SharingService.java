package com.trustvault.access;

import com.trustvault.common.dto.GrantSummary;
import com.trustvault.common.dto.ShareRequest;
import com.trustvault.common.dto.SharedDocumentItem;
import com.trustvault.common.exception.SharingException;
import com.trustvault.common.util.ClientIpResolver;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.identity.VaultUserDetailsService;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerOutcome;
import com.trustvault.vault.DocumentRepository;
import com.trustvault.vault.DocumentStatus;
import com.trustvault.vault.VaultDocument;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Manages document access grants and revocations.
 * Every management action requires Capability.MANAGE via Gatekeeper,
 * and revocations always address grants by (documentId, granteeId).
 */
@Service
public class SharingService {

    private final Gatekeeper gatekeeper;
    private final GrantRepository grantRepository;
    private final UserRepository userRepository;
    private final DocumentRepository documentRepository;
    private final AuditLedger auditLedger;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    public SharingService(
            Gatekeeper gatekeeper,
            GrantRepository grantRepository,
            UserRepository userRepository,
            DocumentRepository documentRepository,
            AuditLedger auditLedger,
            MongoTransactionManager transactionManager,
            Clock clock) {
        this.gatekeeper = gatekeeper;
        this.grantRepository = grantRepository;
        this.userRepository = userRepository;
        this.documentRepository = documentRepository;
        this.auditLedger = auditLedger;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    public GrantSummary share(VaultPrincipal actor, String docPublicId, ShareRequest request) {
        return auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only the owner or an ADMIN may share or change grant levels (G4).
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);

            String normalizedEmail = VaultUserDetailsService.normalizeEmail(request.email());
            User grantee = userRepository.findByEmail(normalizedEmail)
                    .orElseThrow(() -> new SharingException(
                            "No registered TrustVault account found for " + normalizedEmail + "."));

            if (grantee.getPublicId().equals(actor.publicId())) {
                throw new SharingException("You cannot share a document with yourself.");
            }
            if (grantee.getPublicId().equals(doc.getOwnerId())) {
                throw new SharingException("The document owner already has full access.");
            }

            Instant now = Instant.now(clock);
            AccessGrant existing = grantRepository
                    .findByDocumentIdAndGranteeIdAndStatus(docPublicId, grantee.getPublicId(), GrantStatus.ACTIVE)
                    .orElse(null);

            AccessGrant saved;
            if (existing != null) {
                GrantLevel previousLevel = existing.getLevel();
                existing.updateLevel(request.level(), actor.publicId(), now);
                saved = grantRepository.save(existing);
                auditLedger.appendInsideTransaction(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.SHARE_UPDATED,
                        doc.getPublicId(),
                        doc.getFileName(),
                        grantee.getPublicId(),
                        previousLevel.name() + "->" + request.level().name(),
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
            } else {
                AccessGrant created = new AccessGrant(
                        PublicIdGenerator.newGrantId(),
                        docPublicId,
                        grantee.getPublicId(),
                        request.level(),
                        GrantStatus.ACTIVE,
                        actor.publicId(),
                        now);
                saved = grantRepository.insert(created);
                auditLedger.appendInsideTransaction(new LedgerEntry(
                        actor.publicId(),
                        actor.email(),
                        LedgerAction.SHARE,
                        doc.getPublicId(),
                        doc.getFileName(),
                        grantee.getPublicId(),
                        request.level().name(),
                        LedgerOutcome.ALLOWED,
                        ClientIpResolver.currentIp()));
            }

            return GrantSummary.of(saved, grantee.getEmail(), grantee.getDisplayName());
        });
    }

    public void revoke(VaultPrincipal actor, String docPublicId, String granteeUserId) {
        auditLedger.runInTransaction(transactionTemplate, () -> {
            // AUTHZ: Only the owner or an ADMIN may revoke access (G4).
            VaultDocument doc = gatekeeper.require(actor, docPublicId, Capability.MANAGE);

            if (!PublicIdGenerator.isValidUserId(granteeUserId)) {
                throw new SharingException("Invalid recipient user ID.");
            }

            // G2/T06: Look up grant strictly by (documentId, granteeId), never a bare grant ID.
            AccessGrant activeGrant = grantRepository
                    .findByDocumentIdAndGranteeIdAndStatus(docPublicId, granteeUserId, GrantStatus.ACTIVE)
                    .orElseThrow(() -> new SharingException("No active grant found for that user."));

            activeGrant.revoke(actor.publicId(), Instant.now(clock));
            grantRepository.save(activeGrant);
            auditLedger.appendInsideTransaction(new LedgerEntry(
                    actor.publicId(),
                    actor.email(),
                    LedgerAction.REVOKE,
                    doc.getPublicId(),
                    doc.getFileName(),
                    granteeUserId,
                    activeGrant.getLevel().name(),
                    LedgerOutcome.ALLOWED,
                    ClientIpResolver.currentIp()));
            return null;
        });
    }

    public List<GrantSummary> listGrants(VaultPrincipal actor, String docPublicId) {
        // AUTHZ: Only the owner or an ADMIN may inspect a document's grant list.
        gatekeeper.require(actor, docPublicId, Capability.MANAGE);

        List<AccessGrant> grants = grantRepository
                .findByDocumentIdAndStatusOrderByGrantedAtDesc(docPublicId, GrantStatus.ACTIVE);
        if (grants.isEmpty()) {
            return List.of();
        }

        Map<String, User> granteesById = loadUsersByPublicId(
                grants.stream().map(AccessGrant::getGranteeId).distinct().toList());

        return grants.stream().map(grant -> {
            User grantee = granteesById.get(grant.getGranteeId());
            String email = grantee != null ? grantee.getEmail() : "unknown";
            String name = grantee != null ? grantee.getDisplayName() : "Unknown user";
            return GrantSummary.of(grant, email, name);
        }).toList();
    }

    public List<SharedDocumentItem> listSharedWithMe(VaultPrincipal actor) {
        List<AccessGrant> grants = grantRepository
                .findByGranteeIdAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE);
        if (grants.isEmpty()) {
            return List.of();
        }

        List<String> docIds = grants.stream().map(AccessGrant::getDocumentId).distinct().toList();
        Map<String, VaultDocument> activeDocs = documentRepository
                .findByPublicIdInAndStatus(docIds, DocumentStatus.ACTIVE)
                .stream()
                .collect(Collectors.toMap(VaultDocument::getPublicId, Function.identity()));
        if (activeDocs.isEmpty()) {
            return List.of();
        }

        Map<String, User> ownersById = loadUsersByPublicId(
                activeDocs.values().stream().map(VaultDocument::getOwnerId).distinct().toList());

        return grants.stream()
                .filter(g -> activeDocs.containsKey(g.getDocumentId()))
                .map(g -> {
                    VaultDocument doc = activeDocs.get(g.getDocumentId());
                    User owner = ownersById.get(doc.getOwnerId());
                    String ownerName = owner != null ? owner.getDisplayName() : "Owner";
                    String ownerEmail = owner != null ? owner.getEmail() : "";
                    return new SharedDocumentItem(
                            doc.getPublicId(),
                            doc.getFileName(),
                            doc.getContentType(),
                            doc.getSizeBytes(),
                            ownerName,
                            ownerEmail,
                            g.getLevel(),
                            g.getGrantedAt());
                })
                .toList();
    }

    private Map<String, User> loadUsersByPublicId(Collection<String> publicIds) {
        if (publicIds.isEmpty()) {
            return Map.of();
        }
        return userRepository.findByPublicIdIn(publicIds).stream()
                .collect(Collectors.toMap(User::getPublicId, Function.identity(), (first, ignored) -> first));
    }

    public Map<String, Long> countActiveGrantsByDoc(List<String> docPublicIds) {
        if (docPublicIds.isEmpty()) {
            return Map.of();
        }
        return grantRepository.findByDocumentIdInAndStatus(docPublicIds, GrantStatus.ACTIVE)
                .stream()
                .collect(Collectors.groupingBy(AccessGrant::getDocumentId, Collectors.counting()));
    }

    public long countActiveSharedWithMe(VaultPrincipal actor) {
        List<AccessGrant> grants = grantRepository
                .findByGranteeIdAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE);
        if (grants.isEmpty()) {
            return 0L;
        }
        List<String> docIds = grants.stream().map(AccessGrant::getDocumentId).distinct().toList();
        return documentRepository.countByPublicIdInAndStatus(docIds, DocumentStatus.ACTIVE);
    }

    public long countActiveGrantsGivenBy(VaultPrincipal actor) {
        return grantRepository.countByGrantedByAndStatus(actor.publicId(), GrantStatus.ACTIVE);
    }

    public long countAllActiveGrants() {
        return grantRepository.countByStatus(GrantStatus.ACTIVE);
    }

    public void revokeAllInvolvingAccount(String userPublicId) {
        Instant now = Instant.now(clock);
        List<AccessGrant> received = grantRepository
                .findByGranteeIdAndStatusOrderByGrantedAtDesc(userPublicId, GrantStatus.ACTIVE);
        for (AccessGrant g : received) {
            g.revoke(userPublicId, now);
            grantRepository.save(g);
        }
        List<AccessGrant> granted = grantRepository
                .findByGrantedByAndStatusOrderByGrantedAtDesc(userPublicId, GrantStatus.ACTIVE);
        for (AccessGrant g : granted) {
            g.revoke(userPublicId, now);
            grantRepository.save(g);
        }
    }
}
