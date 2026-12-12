package com.trustvault.ledger;

/**
 * Canonical security-sensitive actions recorded in the tamper-evident ledger.
 */
public enum LedgerAction {
    USER_REGISTERED,
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    LOGOUT,
    PASSWORD_CHANGED,
    PROFILE_UPDATED,
    TOTP_ENABLED,
    TOTP_DISABLED,
    TOTP_VERIFIED,
    TOTP_FAILED,
    RECOVERY_CODE_USED,
    RECOVERY_CODES_REGENERATED,
    SESSION_REVOKED,
    ACCOUNT_DELETED,
    UPLOAD,
    RENAME,
    STAR,
    UNSTAR,
    SHARE,
    SHARE_UPDATED,
    REVOKE,
    VIEW,
    DOWNLOAD,
    TRASH,
    RESTORE,
    PERMANENT_DELETE,
    DELETE,
    ACCESS_DENIED
}
