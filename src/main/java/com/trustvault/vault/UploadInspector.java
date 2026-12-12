package com.trustvault.vault;

import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.config.VaultProperties;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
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

    /**
     * Validates a profile photo upload (PNG/JPEG only, <= 2 MB, <= 2048 px) and re-encodes
     * it to strip any embedded metadata or trailing payload.
     */
    public InspectedUpload inspectAvatarPhoto(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new InvalidUploadException("Please choose a PNG or JPEG image.");
        }
        long maxPhotoBytes = 2L * 1024L * 1024L;
        if (file.getSize() > maxPhotoBytes) {
            throw new InvalidUploadException("Profile photo exceeds the 2 MB limit.");
        }
        String sanitizedName = sanitizeFilename(file.getOriginalFilename());
        String ext = extractExtension(sanitizedName);
        if (!"png".equals(ext) && !"jpg".equals(ext) && !"jpeg".equals(ext)) {
            throw new InvalidUploadException("Profile photo must be a PNG or JPEG file.");
        }
        byte[] raw = readBoundedBytes(file, maxPhotoBytes);
        String detected = tika.detect(raw);
        if (!ALLOWED_EXTENSION_MIMES.get(ext).contains(detected)) {
            throw new InvalidUploadException("Image file contents do not match its extension.");
        }
        try (ImageInputStream iis = ImageIO.createImageInputStream(new ByteArrayInputStream(raw))) {
            if (iis == null) {
                throw new InvalidUploadException("Invalid image file.");
            }
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) {
                throw new InvalidUploadException("Unsupported image format.");
            }
            ImageReader reader = readers.next();
            try {
                reader.setInput(iis, true, true);
                int w = reader.getWidth(0);
                int h = reader.getHeight(0);
                if (w <= 0 || h <= 0 || w > 2048 || h > 2048) {
                    throw new InvalidUploadException("Profile photo dimensions must not exceed 2048 px.");
                }
                BufferedImage decoded = reader.read(0);
                if (decoded == null) {
                    throw new InvalidUploadException("Unable to decode image.");
                }
                BufferedImage clean = new BufferedImage(decoded.getWidth(), decoded.getHeight(), BufferedImage.TYPE_INT_ARGB);
                Graphics2D g = clean.createGraphics();
                try {
                    g.drawImage(decoded, 0, 0, null);
                } finally {
                    g.dispose();
                }
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                if (!ImageIO.write(clean, "png", out)) {
                    throw new InvalidUploadException("Unable to process profile photo.");
                }
                byte[] cleanBytes = out.toByteArray();
                return new InspectedUpload("avatar.png", "image/png", cleanBytes.length, sha256Hex(cleanBytes), cleanBytes);
            } finally {
                reader.dispose();
            }
        } catch (IOException ex) {
            throw new InvalidUploadException("Unable to process profile photo.");
        }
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
        return readBoundedBytes(file, maxSizeBytes);
    }

    private byte[] readBoundedBytes(MultipartFile file, long limitBytes) {
        try (InputStream in = file.getInputStream();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            long total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > limitBytes) {
                    throw new InvalidUploadException("File exceeds the maximum allowed size limit.");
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
