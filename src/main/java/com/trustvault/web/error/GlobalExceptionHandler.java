package com.trustvault.web.error;

import com.trustvault.common.exception.DocumentNotFoundException;
import com.trustvault.common.exception.ForbiddenAccessException;
import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.common.exception.LedgerUnavailableException;
import com.trustvault.common.exception.SharingException;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Centralized exception handler that returns uniform 404/403 responses without metadata leakage,
 * logs server-side correlation IDs, and never exposes stack traces.
 */
@ControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler({DocumentNotFoundException.class, NoResourceFoundException.class})
    public Object handleNotFound(HttpServletRequest request) {
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "Document not found"));
        }
        return errorView("error/404", HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(ForbiddenAccessException.class)
    public Object handleForbidden(HttpServletRequest request) {
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Access denied"));
        }
        return errorView("error/403", HttpStatus.FORBIDDEN);
    }

    @ExceptionHandler(InvalidUploadException.class)
    public Object handleInvalidUpload(InvalidUploadException ex, HttpServletRequest request) {
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", ex.getMessage()));
        }
        return uploadErrorView(ex.getMessage());
    }

    @ExceptionHandler(SharingException.class)
    public Object handleSharing(SharingException ex, HttpServletRequest request) {
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", ex.getMessage()));
        }
        return errorView("error/403", HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public Object handleMaxSize(HttpServletRequest request) {
        String message = "File exceeds the maximum allowed size of 10 MB.";
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", message));
        }
        return uploadErrorView(message);
    }

    @ExceptionHandler(MultipartException.class)
    public Object handleMultipart(MultipartException ex, HttpServletRequest request) {
        log.warn("Invalid multipart upload request: {}", ex.getMessage());
        String message = "Invalid upload request. Ensure a single file under 10 MB is selected.";
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", message));
        }
        return uploadErrorView(message);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadableBody(HttpMessageNotReadableException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", "Malformed request body"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, String>> handleMethodNotSupported(HttpRequestMethodNotSupportedException ex) {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
                .body(Map.of("error", "Method not allowed"));
    }

    @ExceptionHandler(LedgerUnavailableException.class)
    public Object handleLedgerUnavailable(LedgerUnavailableException ex, HttpServletRequest request) {
        log.error("Audit ledger unavailable; request refused (fail closed)", ex);
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(Map.of("error", "Audit ledger unavailable; request refused"));
        }
        return errorView("error/503", HttpStatus.SERVICE_UNAVAILABLE);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleValidation(MethodArgumentNotValidException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", "Invalid request input"));
    }

    @ExceptionHandler(Exception.class)
    public Object handleUnexpected(Exception ex, HttpServletRequest request) {
        String correlationId = UUID.randomUUID().toString();
        log.error("Unhandled error [correlationId={}]", correlationId, ex);
        if (isApiRequest(request)) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of(
                            "error", "An unexpected error occurred",
                            "correlationId", correlationId));
        }
        ModelAndView mv = new ModelAndView("error/500", HttpStatus.INTERNAL_SERVER_ERROR);
        mv.addObject("correlationId", correlationId);
        return mv;
    }

    private static boolean isApiRequest(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String accept = request.getHeader("Accept");
        return (uri != null && uri.startsWith("/api/"))
                || (accept != null && accept.contains("application/json") && !accept.contains("text/html"));
    }

    private static ModelAndView uploadErrorView(String message) {
        ModelAndView mv = new ModelAndView("documents/upload", HttpStatus.BAD_REQUEST);
        mv.addObject("activeNav", "upload");
        mv.addObject("pageTitle", "Upload document");
        mv.addObject("errorMessage", message);
        return mv;
    }

    private static ModelAndView errorView(String viewName, HttpStatus status) {
        ModelAndView mv = new ModelAndView(viewName);
        mv.setStatus(status);
        return mv;
    }
}
