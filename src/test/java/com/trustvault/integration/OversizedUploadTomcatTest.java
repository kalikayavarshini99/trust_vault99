package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import java.io.ByteArrayOutputStream;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;

/**
 * Verifies real embedded Tomcat handling when an upload exceeds max-request-size (11 MB).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class OversizedUploadTomcatTest {

    private static final Pattern CSRF_INPUT =
            Pattern.compile("name=\"_csrf\"\\s+value=\"([^\"]+)\"");

    @LocalServerPort
    private int port;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Test
    void T28_realTomcatOversizedMultipartUploadRendersStyledErrorNeverRawTomcatPage() throws Exception {
        String email = "tomcat413-" + UUID.randomUUID() + "@example.com";
        String password = "StrongPassword123!";
        userRepository.insert(new User(
                PublicIdGenerator.newUserId(),
                email,
                passwordEncoder.encode(password),
                "Tomcat Tester",
                UserRole.USER,
                Instant.now()));

        CookieManager cookies = new CookieManager();
        HttpClient client = HttpClient.newBuilder()
                .cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        String baseUrl = "http://localhost:" + port;
        HttpResponse<String> loginPage = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/login")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        String loginCsrf = extractCsrf(loginPage.body());

        String formBody = "_csrf=" + URLEncoder.encode(loginCsrf, StandardCharsets.UTF_8)
                + "&email=" + URLEncoder.encode(email, StandardCharsets.UTF_8)
                + "&password=" + URLEncoder.encode(password, StandardCharsets.UTF_8);
        HttpResponse<String> loginResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/login"))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(formBody))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(loginResp.statusCode()).isEqualTo(200);

        HttpResponse<String> uploadPage = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/upload")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(uploadPage.statusCode()).isEqualTo(200);
        String uploadCsrf = extractCsrf(uploadPage.body());

        // 12 MB payload exceeds both max-file-size (10 MB) and max-request-size (11 MB)
        String boundary = "----TrustVaultBoundary" + UUID.randomUUID();
        byte[] payload12Mb = new byte[12 * 1024 * 1024];
        byte[] pdfHeader = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(pdfHeader, 0, payload12Mb, 0, pdfHeader.length);

        ByteArrayOutputStream multipart = new ByteArrayOutputStream();
        multipart.writeBytes(("--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"_csrf\"\r\n\r\n"
                + uploadCsrf + "\r\n"
                + "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"huge.pdf\"\r\n"
                + "Content-Type: application/pdf\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        multipart.writeBytes(payload12Mb);
        multipart.writeBytes(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));

        HttpResponse<String> uploadResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/upload"))
                        .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                        .header("Accept", "text/html")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(multipart.toByteArray()))
                        .build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(uploadResp.statusCode()).isIn(400, 413);
        assertThat(uploadResp.body()).contains("10 MB");
        assertThat(uploadResp.body()).doesNotContain("HTTP Status 413 – Payload Too Large");
        assertThat(uploadResp.body()).doesNotContain("Apache Tomcat");
    }

    private static String extractCsrf(String html) {
        Matcher m = CSRF_INPUT.matcher(html);
        assertThat(m.find()).as("CSRF hidden field present in HTML").isTrue();
        return m.group(1);
    }
}
