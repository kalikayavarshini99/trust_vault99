package com.trustvault.vault;

import java.awt.AlphaComposite;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.rendering.PDFRenderer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

/**
 * Renders server-controlled previews for VIEW requests (G3).
 * Never returns original file bytes: PDFs become watermarked PNGs (max 10 pages, <=100 DPI),
 * images are dimension-checked (<=6000px) and re-encoded without metadata,
 * and text files are capped at 200 KB and escaped.
 */
@Component
public class PreviewRenderer {

    public static final int MAX_PDF_PAGES = 10;
    public static final float PDF_DPI = 80f;
    public static final int MAX_IMAGE_DIMENSION = 6000;
    public static final int MAX_TEXT_BYTES = 200 * 1024;

    private static final Logger log = LoggerFactory.getLogger(PreviewRenderer.class);
    private static final DateTimeFormatter WATERMARK_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    private final Clock clock;

    public PreviewRenderer(Clock clock) {
        this.clock = clock;
    }

    public PreviewPayload render(VaultDocument doc, byte[] bytes, String viewerEmail) {
        String watermark = viewerEmail + " · " + WATERMARK_TIME.format(Instant.now(clock)) + " · VIEW ONLY";
        String type = doc.getContentType();

        try {
            if ("application/pdf".equals(type)) {
                return renderPdf(bytes, watermark);
            }
            if ("image/png".equals(type) || "image/jpeg".equals(type)) {
                return renderImage(bytes, type, watermark);
            }
            if ("text/plain".equals(type) || "text/markdown".equals(type) || "text/csv".equals(type)) {
                return renderText(bytes, watermark);
            }
            return PreviewPayload.unavailable(watermark, "Preview unavailable for this file type.");
        } catch (Exception ex) {
            log.warn("Preview render failed for doc={} type={}: {}",
                    doc.getPublicId(), type, ex.getClass().getSimpleName());
            return PreviewPayload.unavailable(watermark, "Preview unavailable.");
        }
    }

    private PreviewPayload renderPdf(byte[] bytes, String watermark) throws IOException {
        try (PDDocument pdf = Loader.loadPDF(bytes)) {
            int totalPages = pdf.getNumberOfPages();
            int pagesToRender = Math.min(totalPages, MAX_PDF_PAGES);
            if (pagesToRender <= 0) {
                return PreviewPayload.unavailable(watermark, "Preview unavailable.");
            }
            PDFRenderer renderer = new PDFRenderer(pdf);
            List<String> images = new ArrayList<>(pagesToRender);
            for (int page = 0; page < pagesToRender; page++) {
                BufferedImage pageImg = renderer.renderImageWithDPI(page, PDF_DPI);
                BufferedImage sanitized = copyAndWatermark(pageImg, watermark, false);
                images.add(toDataUri(sanitized, "png", "image/png"));
            }
            String note = totalPages > MAX_PDF_PAGES
                    ? "Showing first " + MAX_PDF_PAGES + " of " + totalPages + " pages."
                    : null;
            return new PreviewPayload(PreviewKind.IMAGES, watermark, images, null, null, note);
        }
    }

    private PreviewPayload renderImage(byte[] bytes, String contentType, String watermark) throws IOException {
        try (ImageInputStream iis = ImageIO.createImageInputStream(new ByteArrayInputStream(bytes))) {
            if (iis == null) {
                return PreviewPayload.unavailable(watermark, "Preview unavailable.");
            }
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) {
                return PreviewPayload.unavailable(watermark, "Preview unavailable.");
            }
            ImageReader reader = readers.next();
            try {
                reader.setInput(iis, true, true);
                int width = reader.getWidth(0);
                int height = reader.getHeight(0);
                if (width <= 0 || height <= 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION) {
                    return PreviewPayload.unavailable(
                            watermark, "Preview unavailable (image dimensions exceed 6000 px limit).");
                }
                BufferedImage decoded = reader.read(0);
                if (decoded == null) {
                    return PreviewPayload.unavailable(watermark, "Preview unavailable.");
                }
                boolean jpeg = "image/jpeg".equals(contentType);
                BufferedImage reencoded = copyAndWatermark(decoded, watermark, jpeg);
                String format = jpeg ? "jpg" : "png";
                return new PreviewPayload(
                        PreviewKind.IMAGES,
                        watermark,
                        List.of(toDataUri(reencoded, format, contentType)),
                        null,
                        null,
                        null);
            } finally {
                reader.dispose();
            }
        }
    }

    private PreviewPayload renderText(byte[] bytes, String watermark) {
        boolean truncated = bytes.length > MAX_TEXT_BYTES;
        int len = Math.min(bytes.length, MAX_TEXT_BYTES);
        String raw = new String(bytes, 0, len, StandardCharsets.UTF_8);
        String clean = raw.replaceAll("[\\p{Cntrl}&&[^\r\n\t]]", "");
        String escaped = HtmlUtils.htmlEscape(clean);
        String note = truncated ? "Preview truncated to 200 KB." : null;
        return new PreviewPayload(PreviewKind.TEXT, watermark, List.of(), clean, escaped, note);
    }

    private static BufferedImage copyAndWatermark(BufferedImage src, String watermark, boolean opaqueRgb) {
        int type = opaqueRgb ? BufferedImage.TYPE_INT_RGB : BufferedImage.TYPE_INT_ARGB;
        BufferedImage copy = new BufferedImage(src.getWidth(), src.getHeight(), type);
        Graphics2D g = copy.createGraphics();
        try {
            if (opaqueRgb) {
                g.setColor(Color.WHITE);
                g.fillRect(0, 0, copy.getWidth(), copy.getHeight());
            }
            g.drawImage(src, 0, 0, null);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            int fontSize = Math.max(12, Math.min(28, copy.getWidth() / 36));
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, fontSize));
            g.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.28f));
            g.setColor(new Color(11, 42, 85));

            FontMetrics fm = g.getFontMetrics();
            int textWidth = fm.stringWidth(watermark);
            int stepY = Math.max(120, copy.getHeight() / 4);
            int stepX = Math.max(textWidth + 60, copy.getWidth() / 2);

            g.rotate(-Math.PI / 8.0, copy.getWidth() / 2.0, copy.getHeight() / 2.0);
            for (int y = -copy.getHeight() / 2; y < copy.getHeight() * 2; y += stepY) {
                for (int x = -copy.getWidth() / 2; x < copy.getWidth() * 2; x += stepX) {
                    g.drawString(watermark, x, y);
                }
            }
        } finally {
            g.dispose();
        }
        return copy;
    }

    private static String toDataUri(BufferedImage img, String format, String mime) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (!ImageIO.write(img, format, out)) {
            throw new IOException("No ImageIO writer for format " + format);
        }
        return "data:" + mime + ";base64," + Base64.getEncoder().encodeToString(out.toByteArray());
    }

    public enum PreviewKind {
        IMAGES,
        TEXT,
        UNAVAILABLE
    }

    public record PreviewPayload(
            PreviewKind kind,
            String watermark,
            List<String> imageDataUris,
            String plainText,
            String escapedText,
            String notice
    ) {
        public static PreviewPayload unavailable(String watermark, String notice) {
            return new PreviewPayload(PreviewKind.UNAVAILABLE, watermark, List.of(), null, null, notice);
        }
    }
}
