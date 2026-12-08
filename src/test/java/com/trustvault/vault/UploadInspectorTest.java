package com.trustvault.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.trustvault.common.exception.InvalidUploadException;
import com.trustvault.config.VaultProperties;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;

class UploadInspectorTest {

    private final UploadInspector inspector = new UploadInspector(new VaultProperties());

    @Test
    void acceptsValidPdfAndTextAndSanitizesFilename() {
        byte[] pdfBytes = "%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
                .getBytes(StandardCharsets.US_ASCII);
        MockMultipartFile pdf = new MockMultipartFile(
                "file", "../../dir/Q3\\Board\r\nPack.pdf", "application/pdf", pdfBytes);

        UploadInspector.InspectedUpload inspected = inspector.inspect(pdf);
        assertThat(inspected.fileName()).isEqualTo("BoardPack.pdf");
        assertThat(inspected.contentType()).isEqualTo("application/pdf");
        assertThat(inspected.sha256()).hasSize(64);
    }

    @Test
    void T12_T13_rejectsHtmlRenamedToPdfSvgAndExecutable() {
        byte[] htmlBytes = "<!DOCTYPE html><html><body><script>alert(1)</script></body></html>"
                .getBytes(StandardCharsets.UTF_8);
        MockMultipartFile htmlAsPdf = new MockMultipartFile(
                "file", "report.pdf", "application/pdf", htmlBytes);

        assertThatThrownBy(() -> inspector.inspect(htmlAsPdf))
                .isInstanceOf(InvalidUploadException.class);

        byte[] svgBytes = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"
                .getBytes(StandardCharsets.UTF_8);
        MockMultipartFile svgAsPng = new MockMultipartFile(
                "file", "avatar.png", "image/png", svgBytes);

        assertThatThrownBy(() -> inspector.inspect(svgAsPng))
                .isInstanceOf(InvalidUploadException.class);

        byte[] exeBytes = new byte[] {'M', 'Z', 0x50, 0x00, 0x02, 0x00, 0x00, 0x00};
        MockMultipartFile exeAsTxt = new MockMultipartFile(
                "file", "notes.txt", "text/plain", exeBytes);

        assertThatThrownBy(() -> inspector.inspect(exeAsTxt))
                .isInstanceOf(InvalidUploadException.class);
    }

    @Test
    void T13_rejectsOversizedUpload() {
        byte[] tooBig = new byte[10 * 1024 * 1024 + 1];
        MockMultipartFile file = new MockMultipartFile("file", "huge.txt", "text/plain", tooBig);
        assertThatThrownBy(() -> inspector.inspect(file))
                .isInstanceOf(InvalidUploadException.class)
                .hasMessageContaining("10 MB");
    }

    @Test
    void truncatesLongFilenameTo120CharsPreservingExtension() {
        String longStem = "a".repeat(150);
        String sanitized = UploadInspector.sanitizeFilename(longStem + ".pdf");
        assertThat(sanitized).hasSize(120).endsWith(".pdf");
    }
}
