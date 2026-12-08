package com.trustvault.common.exception;

/**
 * Thrown when an actor has a relationship to a document (e.g. VIEW grantee or ADMIN)
 * but lacks the requested capability (G3/G4: 403).
 */
public class ForbiddenAccessException extends RuntimeException {

    public ForbiddenAccessException() {
        super("Access denied");
    }
}
