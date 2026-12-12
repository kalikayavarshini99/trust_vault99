package com.trustvault.vault;

import com.trustvault.access.SharingService;
import com.trustvault.common.dto.LedgerEventSummary;
import com.trustvault.identity.AccountSettingsService;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerVerificationResult;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

/**
 * Computes live dashboard KPIs, recent document activity, and admin ledger summary
 * strictly from authorized services and MongoDB data.
 */
@Service
public class DashboardService {

    private final DocumentService documentService;
    private final SharingService sharingService;
    private final StarredService starredService;
    private final AccountSettingsService accountSettingsService;
    private final AuditLedger auditLedger;
    private final Clock clock;

    public DashboardService(
            DocumentService documentService,
            SharingService sharingService,
            StarredService starredService,
            AccountSettingsService accountSettingsService,
            AuditLedger auditLedger,
            Clock clock) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.starredService = starredService;
        this.accountSettingsService = accountSettingsService;
        this.auditLedger = auditLedger;
        this.clock = clock;
    }

    public DashboardView buildOverview(VaultPrincipal actor) {
        DocumentService.OwnedSnapshot ownedSnapshot;
        long sharedWithMeCount;
        long activeGrantsGiven;
        long starredCount;
        LedgerVerificationResult ledgerStatus;

        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<DocumentService.OwnedSnapshot> ownedFuture = exec.submit(() -> documentService.getOwnedSnapshot(actor));
            Future<Long> sharedFuture = exec.submit(() -> sharingService.countActiveSharedWithMe(actor));
            Future<Long> grantsFuture = exec.submit(() -> sharingService.countActiveGrantsGivenBy(actor));
            Future<Long> starredFuture = exec.submit(() -> starredService.countAccessibleStarred(actor));
            Future<LedgerVerificationResult> ledgerFuture = actor.isAdmin()
                    ? exec.submit(auditLedger::verify)
                    : null;

            ownedSnapshot = await(ownedFuture);
            sharedWithMeCount = await(sharedFuture);
            activeGrantsGiven = await(grantsFuture);
            starredCount = await(starredFuture);
            ledgerStatus = ledgerFuture != null ? await(ledgerFuture) : null;
        }

        List<String> allOwnedDocIds = ownedSnapshot.allDocumentIds();
        Instant sevenDaysAgo = Instant.now(clock).minus(Duration.ofDays(7));
        long recentEventsCount;
        List<LedgerEventSummary> recentActivity;
        if (allOwnedDocIds.isEmpty()) {
            recentEventsCount = 0L;
            recentActivity = List.of();
        } else {
            try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
                Future<Long> recentCountFuture = exec.submit(() ->
                        auditLedger.countRecentForDocuments(allOwnedDocIds, sevenDaysAgo));
                Future<List<LedgerEventSummary>> activityFuture = exec.submit(() ->
                        auditLedger.readForDocuments(allOwnedDocIds, null, PageRequest.of(0, 8))
                                .getContent()
                                .stream()
                                .map(LedgerEventSummary::from)
                                .toList());
                recentEventsCount = await(recentCountFuture);
                recentActivity = await(activityFuture);
            }
        }

        return new DashboardView(
                ownedSnapshot.activeCount(),
                ownedSnapshot.trashedCount(),
                ownedSnapshot.activeStorageBytes(),
                sharedWithMeCount,
                activeGrantsGiven,
                starredCount,
                recentEventsCount,
                recentActivity,
                ledgerStatus);
    }

    private static <T> T await(Future<T> future) {
        try {
            return future.get();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while building dashboard overview", ex);
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new IllegalStateException("Failed to build dashboard overview", ex.getCause());
        }
    }

    public AdminMetrics buildAdminMetrics() {
        return new AdminMetrics(
                accountSettingsService.countUsers(),
                documentService.countActiveDocuments(),
                sharingService.countAllActiveGrants());
    }

    public record DashboardView(
            int ownedDocuments,
            int trashedDocuments,
            long ownedStorageBytes,
            long sharedWithMe,
            long activeGrantsGiven,
            long starredDocuments,
            long eventsLast7Days,
            List<LedgerEventSummary> recentActivity,
            LedgerVerificationResult adminLedgerStatus
    ) {
    }

    public record AdminMetrics(
            long registeredUsers,
            long activeDocuments,
            long activeGrants
    ) {
    }
}
