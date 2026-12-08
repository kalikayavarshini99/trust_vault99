package com.trustvault.ledger;

/**
 * Canonical security-sensitive actions recorded in the tamper-evident ledger.
 */
public enum LedgerAction {
    USER_REGISTERED,
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    LOGOUT,
    UPLOAD,
    SHARE,
    SHARE_UPDATED,
    REVOKE,
    VIEW,
    DOWNLOAD,
    DELETE,
    ACCESS_DENIED
}
