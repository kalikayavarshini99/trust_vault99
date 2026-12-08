package com.trustvault.common.exception;

/**
 * Thrown when an audit ledger write fails on VIEW or DOWNLOAD so content delivery fails closed (503).
 */
public class LedgerUnavailableException extends RuntimeException {

    public LedgerUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
