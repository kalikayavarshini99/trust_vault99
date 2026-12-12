package com.trustvault.access;

import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
import com.trustvault.vault.DocumentStatus;
import com.trustvault.vault.VaultDocument;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/**
 * Computes sent and received sharing notifications freshly from MongoDB on every request.
 * Only ACTIVE grants referencing ACTIVE documents are ever exposed (enforcing G1/G2).
 */
@Service
public class NotificationService {

    private static final int MAX_ITEMS = 25;

    private final GrantRepository grantRepository;
    private final DocumentRepository documentRepository;
    private final UserRepository userRepository;
    private final Clock clock;

    public NotificationService(
            GrantRepository grantRepository,
            DocumentRepository documentRepository,
            UserRepository userRepository,
            Clock clock) {
        this.grantRepository = grantRepository;
        this.documentRepository = documentRepository;
        this.userRepository = userRepository;
        this.clock = clock;
    }

    public NotificationFeed forActor(VaultPrincipal actor) {
        if (actor == null) {
            return NotificationFeed.empty();
        }

        Instant seenAt;
        boolean shareAlertsEnabled;
        List<AccessGrant> received;
        List<AccessGrant> sent;
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<User> userFuture = exec.submit(() ->
                    userRepository.findByPublicId(actor.publicId()).orElse(null));
            Future<List<AccessGrant>> receivedFuture = exec.submit(() ->
                    grantRepository.findByGranteeIdAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE));
            Future<List<AccessGrant>> sentFuture = exec.submit(() ->
                    grantRepository.findByGrantedByAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE));
            User loaded = await(userFuture);
            seenAt = loaded != null ? loaded.getNotificationsSeenAt() : null;
            shareAlertsEnabled = loaded == null || loaded.isNotifyShareEvents();
            received = await(receivedFuture);
            sent = await(sentFuture);
        }

        if (!shareAlertsEnabled || (received.isEmpty() && sent.isEmpty())) {
            return NotificationFeed.empty();
        }

        Set<String> docIds = new HashSet<>();
        Set<String> userIds = new HashSet<>();
        for (AccessGrant g : received) {
            docIds.add(g.getDocumentId());
            userIds.add(g.getGrantedBy());
        }
        for (AccessGrant g : sent) {
            docIds.add(g.getDocumentId());
            userIds.add(g.getGranteeId());
        }

        Map<String, VaultDocument> activeDocs;
        Map<String, User> usersById;
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Map<String, VaultDocument>> docsFuture = exec.submit(() ->
                    documentRepository.findByPublicIdInAndStatus(docIds, DocumentStatus.ACTIVE)
                            .stream()
                            .collect(Collectors.toMap(VaultDocument::getPublicId, Function.identity())));
            Future<Map<String, User>> usersFuture = exec.submit(() -> loadUsersByPublicId(userIds));
            activeDocs = await(docsFuture);
            usersById = await(usersFuture);
        }

        if (activeDocs.isEmpty()) {
            return NotificationFeed.empty();
        }

        List<NotificationItem> allItems = new ArrayList<>();
        appendItems(allItems, received, NotificationKind.RECEIVED, activeDocs, usersById, seenAt);
        appendItems(allItems, sent, NotificationKind.SENT, activeDocs, usersById, seenAt);

        allItems.sort(Comparator.comparing(NotificationItem::at).reversed());

        long unreadReceived = allItems.stream()
                .filter(item -> item.unread() && item.kind() == NotificationKind.RECEIVED)
                .count();
        long unreadSent = allItems.stream()
                .filter(item -> item.unread() && item.kind() == NotificationKind.SENT)
                .count();
        long unreadTotal = unreadReceived + unreadSent;

        List<NotificationItem> bounded = allItems.size() > MAX_ITEMS
                ? List.copyOf(allItems.subList(0, MAX_ITEMS))
                : List.copyOf(allItems);

        return new NotificationFeed(unreadTotal, unreadReceived, unreadSent, bounded);
    }

    /**
     * Lightweight unread notification count for inner pages without hydrating user/document details.
     */
    public long countUnread(VaultPrincipal actor) {
        if (actor == null) {
            return 0L;
        }

        Instant seenAt;
        boolean shareAlertsEnabled;
        List<AccessGrant> received;
        List<AccessGrant> sent;
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<User> userFuture = exec.submit(() ->
                    userRepository.findByPublicId(actor.publicId()).orElse(null));
            Future<List<AccessGrant>> receivedFuture = exec.submit(() ->
                    grantRepository.findByGranteeIdAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE));
            Future<List<AccessGrant>> sentFuture = exec.submit(() ->
                    grantRepository.findByGrantedByAndStatusOrderByGrantedAtDesc(actor.publicId(), GrantStatus.ACTIVE));
            User loaded = await(userFuture);
            seenAt = loaded != null ? loaded.getNotificationsSeenAt() : null;
            shareAlertsEnabled = loaded == null || loaded.isNotifyShareEvents();
            received = await(receivedFuture);
            sent = await(sentFuture);
        }

        if (!shareAlertsEnabled || (received.isEmpty() && sent.isEmpty())) {
            return 0L;
        }

        List<AccessGrant> candidates = new ArrayList<>();
        Set<String> candidateDocIds = new HashSet<>();
        for (AccessGrant g : received) {
            if (g.getGrantedAt() != null && (seenAt == null || g.getGrantedAt().isAfter(seenAt))) {
                candidates.add(g);
                candidateDocIds.add(g.getDocumentId());
            }
        }
        for (AccessGrant g : sent) {
            if (g.getGrantedAt() != null && (seenAt == null || g.getGrantedAt().isAfter(seenAt))) {
                candidates.add(g);
                candidateDocIds.add(g.getDocumentId());
            }
        }
        if (candidates.isEmpty()) {
            return 0L;
        }

        Set<String> activeDocIds = documentRepository
                .findByPublicIdInAndStatus(candidateDocIds, DocumentStatus.ACTIVE)
                .stream()
                .map(VaultDocument::getPublicId)
                .collect(Collectors.toSet());
        if (activeDocIds.isEmpty()) {
            return 0L;
        }

        long unread = 0L;
        for (AccessGrant g : candidates) {
            if (activeDocIds.contains(g.getDocumentId())) {
                unread++;
            }
        }
        return unread;
    }

    public void markAllRead(VaultPrincipal actor) {
        if (actor == null) {
            return;
        }
        userRepository.findByPublicId(actor.publicId()).ifPresent(user -> {
            user.markNotificationsSeen(Instant.now(clock));
            userRepository.save(user);
        });
    }

    private void appendItems(
            List<NotificationItem> target,
            List<AccessGrant> grants,
            NotificationKind kind,
            Map<String, VaultDocument> activeDocs,
            Map<String, User> usersById,
            Instant seenAt) {
        for (AccessGrant grant : grants) {
            VaultDocument doc = activeDocs.get(grant.getDocumentId());
            if (doc == null) {
                continue;
            }
            String counterpartId = kind == NotificationKind.RECEIVED ? grant.getGrantedBy() : grant.getGranteeId();
            User counterpart = usersById.get(counterpartId);
            String counterpartName = counterpart != null ? counterpart.getDisplayName() : "User";
            String counterpartEmail = counterpart != null ? counterpart.getEmail() : "";
            boolean unread = seenAt == null || grant.getGrantedAt().isAfter(seenAt);

            target.add(new NotificationItem(
                    kind,
                    doc.getPublicId(),
                    doc.getFileName(),
                    counterpartName,
                    counterpartEmail,
                    grant.getLevel(),
                    grant.getGrantedAt(),
                    unread));
        }
    }

    private Map<String, User> loadUsersByPublicId(Collection<String> publicIds) {
        if (publicIds.isEmpty()) {
            return Map.of();
        }
        return userRepository.findByPublicIdIn(publicIds).stream()
                .collect(Collectors.toMap(User::getPublicId, Function.identity(), (first, ignored) -> first));
    }

    private static <T> T await(Future<T> future) {
        try {
            return future.get();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while loading notifications", ex);
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new IllegalStateException("Failed to load notifications", ex.getCause());
        }
    }

    public enum NotificationKind {
        RECEIVED,
        SENT
    }

    public record NotificationItem(
            NotificationKind kind,
            String documentId,
            String fileName,
            String counterpartName,
            String counterpartEmail,
            GrantLevel level,
            Instant at,
            boolean unread
    ) {
    }

    public record NotificationFeed(
            long unreadCount,
            long unreadReceivedCount,
            long unreadSentCount,
            List<NotificationItem> items
    ) {
        public static NotificationFeed empty() {
            return new NotificationFeed(0L, 0L, 0L, List.of());
        }
    }
}
