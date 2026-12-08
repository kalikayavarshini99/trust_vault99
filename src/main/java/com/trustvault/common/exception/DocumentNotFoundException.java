package com.trustvault.common.exception;

/**
 * Thrown for malformed document IDs, missing documents, deleted documents,
 * or actors with no relationship to the document (G1: uniform 404).
 */
public class DocumentNotFoundException extends RuntimeException {

    public DocumentNotFoundException() {
        super("Document not found");
    }
}
