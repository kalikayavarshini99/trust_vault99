package com.trustvault.vault;

import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.config.VaultProperties;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.apache.tika.Tika;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

/**
 * Validates uploaded files against size limits, filename sanitization rules,
 * Apache Tika magic-byte detection, and extension-to-content-type agreement.
 */
@Component
public class UploadInspector {

    public static final int MAX_FILENAME_LENGTH = 120;

    private static final Map<String, Set<String>> ALLOWED_EXTENSION_MIMES = Map.of(
            "pdf", Set.of("application/pdf"),
            "png", Set.of("image/png"),
            "jpg", Set.of("image/jpeg"),
            "jpeg", Set.of("image/jpeg"),
            "txt", Set.of("text/plain"),
            "md", Set.of("text/plain", "text/markdown", "text/x-web-markdown"),
            "csv", Set.of("text/plain", "text/csv")
    );

    private static final Map<String, String> CANONICAL_MIME_BY_EXT = Map.of(
            "pdf", "application/pdf",
            "png", "image/png",
            "jpg", "image/jpeg",
            "jpeg", "image/jpeg",
            "txt", "text/plain",
            "md", "text/markdown",
            "csv", "text/csv"
    );

    private final Tika tika = new Tika();
    private final long maxSizeBytes;

    public UploadInspector(VaultProperties properties) {
        this.maxSizeBytes = properties.getUpload().getMaxSizeBytes();
    }

    public InspectedUpload inspect(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new InvalidUploadException("Please choose a non-empty file to upload.");
        }
        if (file.getSize() > maxSizeBytes) {
            throw new InvalidUploadException("File exceeds the maximum allowed size of 10 MB.");
        }

        String sanitizedName = sanitizeFilename(file.getOriginalFilename());
        String extension = extractExtension(sanitizedName);
        if (!ALLOWED_EXTENSION_MIMES.containsKey(extension)) {
            throw new InvalidUploadException(
                    "Unsupported file type. Allowed formats: PDF, PNG, JPEG, TXT, MD, CSV.");
        }

        byte[] bytes = readBoundedBytes(file);
        if (bytes.length == 0) {
            throw new InvalidUploadException("Uploaded file is empty.");
        }

        String detectedMagicMime = tika.detect(bytes);
        Set<String> allowedMimes = ALLOWED_EXTENSION_MIMES.get(extension);
        if (!allowedMimes.contains(detectedMagicMime)) {
            throw new InvalidUploadException(
                    "File contents do not match the ." + extension + " extension (detected " + detectedMagicMime + ").");
        }

        if (isTextExtension(extension) && containsNulByte(bytes)) {
            throw new InvalidUploadException("Text file contains binary control bytes and was rejected.");
        }

        String canonicalMime = CANONICAL_MIME_BY_EXT.get(extension);
        String sha256 = sha256Hex(bytes);
        return new InspectedUpload(sanitizedName, canonicalMime, bytes.length, sha256, bytes);
    }

    public static String sanitizeFilename(String rawFilename) {
        if (rawFilename == null) {
            throw new InvalidUploadException("Filename is required.");
        }
        String base = rawFilename.replace('\\', '/');
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }
        String cleaned = base
                .replaceAll("[\\p{Cntrl}]", "")
                .replace("..", "")
                .trim();

        if (cleaned.isBlank() || cleaned.startsWith(".")) {
            throw new InvalidUploadException("Invalid filename.");
        }

        if (cleaned.length() > MAX_FILENAME_LENGTH) {
            int dotIdx = cleaned.lastIndexOf('.');
            if (dotIdx > 0 && dotIdx < cleaned.length() - 1) {
                String ext = cleaned.substring(dotIdx);
                int maxStem = Math.max(1, MAX_FILENAME_LENGTH - ext.length());
                cleaned = cleaned.substring(0, Math.min(dotIdx, maxStem)) + ext;
            } else {
                cleaned = cleaned.substring(0, MAX_FILENAME_LENGTH);
            }
        }
        return cleaned;
    }

    private byte[] readBoundedBytes(MultipartFile file) {
        try (InputStream in = file.getInputStream();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            long total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > maxSizeBytes) {
                    throw new InvalidUploadException("File exceeds the maximum allowed size of 10 MB.");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (IOException ex) {
            throw new InvalidUploadException("Could not read uploaded file.");
        }
    }

    private static String extractExtension(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot <= 0 || dot == filename.length() - 1) {
            return "";
        }
        return filename.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static boolean isTextExtension(String ext) {
        return "txt".equals(ext) || "md".equals(ext) || "csv".equals(ext);
    }

    private static boolean containsNulByte(byte[] bytes) {
        for (byte b : bytes) {
            if (b == 0) {
                return true;
            }
        }
        return false;
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public record InspectedUpload(
            String fileName,
            String contentType,
            long sizeBytes,
            String sha256,
            byte[] bytes
    ) {
    }
}
