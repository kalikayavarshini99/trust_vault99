package com.trustvault.vault;

import static org.assertj.core.api.Assertions.assertThat;

import com.trustvault.vault.PreviewRenderer.PreviewKind;
import com.trustvault.vault.PreviewRenderer.PreviewPayload;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.bson.types.ObjectId;
import org.junit.jupiter.api.Test;

class PreviewRendererTest {

    private final PreviewRenderer renderer = new PreviewRenderer(
            Clock.fixed(Instant.parse("2026-12-08T10:00:00Z"), ZoneOffset.UTC));

    @Test
    void capsPdfPreviewAt10PagesAndAppliesWatermark() throws Exception {
        byte[] pdfBytes;
        try (PDDocument pdf = new PDDocument()) {
            for (int i = 0; i < 12; i++) {
                pdf.addPage(new PDPage());
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            pdf.save(out);
            pdfBytes = out.toByteArray();
        }

        VaultDocument doc = new VaultDocument(
                "doc_1234567890123456789012", "usr_owner", "deck.pdf",
                "application/pdf", pdfBytes.length, "sha", new ObjectId(),
                DocumentStatus.ACTIVE, Instant.now());

        PreviewPayload payload = renderer.render(doc, pdfBytes, "bob@example.com");
        assertThat(payload.kind()).isEqualTo(PreviewKind.IMAGES);
        assertThat(payload.imageDataUris()).hasSize(10);
        assertThat(payload.watermark()).isEqualTo("bob@example.com · 2026-12-08 10:00:00 UTC · VIEW ONLY");
        assertThat(payload.notice()).contains("10 of 12");
    }

    @Test
    void escapesHtmlInTextPreviewAndCapsAt200Kb() {
        byte[] textBytes = ("<script>alert(1)</script>" + "A".repeat(250 * 1024))
                .getBytes(StandardCharsets.UTF_8);
        VaultDocument doc = new VaultDocument(
                "doc_1234567890123456789012", "usr_owner", "notes.txt",
                "text/plain", textBytes.length, "sha", new ObjectId(),
                DocumentStatus.ACTIVE, Instant.now());

        PreviewPayload payload = renderer.render(doc, textBytes, "bob@example.com");
        assertThat(payload.kind()).isEqualTo(PreviewKind.TEXT);
        assertThat(payload.escapedText()).startsWith("&lt;script&gt;alert(1)&lt;/script&gt;");
        assertThat(payload.plainText().length()).isEqualTo(200 * 1024);
        assertThat(payload.notice()).contains("200 KB");
    }

    @Test
    void corruptPdfReturnsPreviewUnavailableWithoutThrowing() {
        byte[] corrupt = "not a real pdf".getBytes(StandardCharsets.UTF_8);
        VaultDocument doc = new VaultDocument(
                "doc_1234567890123456789012", "usr_owner", "bad.pdf",
                "application/pdf", corrupt.length, "sha", new ObjectId(),
                DocumentStatus.ACTIVE, Instant.now());

        PreviewPayload payload = renderer.render(doc, corrupt, "bob@example.com");
        assertThat(payload.kind()).isEqualTo(PreviewKind.UNAVAILABLE);
        assertThat(payload.notice()).contains("Preview unavailable");
    }
}
