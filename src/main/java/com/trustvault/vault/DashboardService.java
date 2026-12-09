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
    private final AccountSettingsService accountSettingsService;
    private final AuditLedger auditLedger;
    private final Clock clock;

    public DashboardService(
            DocumentService documentService,
            SharingService sharingService,
            AccountSettingsService accountSettingsService,
            AuditLedger auditLedger,
            Clock clock) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.accountSettingsService = accountSettingsService;
        this.auditLedger = auditLedger;
        this.clock = clock;
    }

    public DashboardView buildOverview(VaultPrincipal actor) {
        DocumentService.OwnedSnapshot ownedSnapshot = documentService.getOwnedSnapshot(actor);
        int ownedCount = ownedSnapshot.activeCount();
        long ownedStorageBytes = ownedSnapshot.activeStorageBytes();
        int sharedWithMeCount = sharingService.listSharedWithMe(actor).size();
        long activeGrantsGiven = sharingService.countActiveGrantsGivenBy(actor);

        List<String> allOwnedDocIds = ownedSnapshot.allDocumentIds();
        Instant sevenDaysAgo = Instant.now(clock).minus(Duration.ofDays(7));
        long recentEventsCount = auditLedger.countRecentForDocuments(allOwnedDocIds, sevenDaysAgo);

        List<LedgerEventSummary> recentActivity = auditLedger
                .readForDocuments(allOwnedDocIds, null, PageRequest.of(0, 8))
                .getContent()
                .stream()
                .map(LedgerEventSummary::from)
                .toList();

        LedgerVerificationResult ledgerStatus = actor.isAdmin() ? auditLedger.verify() : null;

        return new DashboardView(
                ownedCount,
                ownedStorageBytes,
                sharedWithMeCount,
                activeGrantsGiven,
                recentEventsCount,
                recentActivity,
                ledgerStatus);
    }

    public AdminMetrics buildAdminMetrics() {
        return new AdminMetrics(
                accountSettingsService.countUsers(),
                documentService.countActiveDocuments(),
                sharingService.countAllActiveGrants());
    }

    public record DashboardView(
            int ownedDocuments,
            long ownedStorageBytes,
            int sharedWithMe,
            long activeGrantsGiven,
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
