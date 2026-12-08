package com.trustvault.common.dto;

import com.trustvault.access.AccessGrant;
import com.trustvault.access.GrantLevel;
import java.time.Instant;

/**
 * Immutable public view of an active document grant.
 * Grants are addressed by (documentId, granteeId), never a bare grant ID.
 */
public record GrantSummary(
        String documentId,
        String granteeId,
        String granteeEmail,
        String granteeDisplayName,
        GrantLevel level,
        Instant grantedAt
) {
    public static GrantSummary of(AccessGrant grant, String granteeEmail, String granteeDisplayName) {
        return new GrantSummary(
                grant.getDocumentId(),
                grant.getGranteeId(),
                granteeEmail,
                granteeDisplayName,
                grant.getLevel(),
                grant.getGrantedAt());
    }
}
