package com.trustvault.common.exception;

/**
 * Thrown for invalid sharing operations (unknown grantee email, self-share, owner-share, missing grant).
 */
public class SharingException extends RuntimeException {

    public SharingException(String message) {
        super(message);
    }
}
