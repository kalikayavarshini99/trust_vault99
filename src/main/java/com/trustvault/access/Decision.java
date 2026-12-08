package com.trustvault.access;

import com.trustvault.vault.VaultDocument;

/**
 * Immutable authorization outcome produced by Gatekeeper.
 */
public record Decision(
        VaultDocument document,
        boolean owner,
        GrantLevel grantLevel,
        boolean adminManage
) {
    public boolean canView() {
        return owner || grantLevel == GrantLevel.VIEW || grantLevel == GrantLevel.DOWNLOAD;
    }

    public boolean canDownload() {
        return owner || grantLevel == GrantLevel.DOWNLOAD;
    }

    public boolean canManage() {
        return owner || adminManage;
    }
}
