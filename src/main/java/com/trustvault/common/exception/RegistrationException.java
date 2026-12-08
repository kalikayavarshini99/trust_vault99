package com.trustvault.common.exception;

/**
 * Thrown when account registration fails (e.g., duplicate email or invalid display name).
 */
public class RegistrationException extends RuntimeException {

    public RegistrationException(String message) {
        super(message);
    }
}
