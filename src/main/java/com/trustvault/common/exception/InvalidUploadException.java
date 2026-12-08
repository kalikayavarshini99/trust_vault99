package com.trustvault.common.exception;

/**
 * Thrown when an uploaded file fails size, magic-byte, extension, or filename validation.
 */
public class InvalidUploadException extends RuntimeException {

    public InvalidUploadException(String message) {
        super(message);
    }
}
