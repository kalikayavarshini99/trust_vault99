package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Live end-to-end attack suite executed against a running TrustVault deployment via:
 *   ./mvnw verify -Dgroups=live -Dtv.target=https://your-app.onrender.com
 */
@Tag("live")
@EnabledIfSystemProperty(named = "tv.target", matches = "https?://.+")
class LiveAttackSuiteIT {

    private static final String SECRET_PAYLOAD = "LIVE_ATTACK_SUITE_CONFIDENTIAL_PAYLOAD_7731";
    private static final String SECRET_FILENAME = "live-secret-memo.txt";

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void endToEndLiveAttackVerification() throws Exception {
        String baseUrl = normalizeBaseUrl(System.getProperty("tv.target"));
        String runId = UUID.randomUUID().toString().substring(0, 8);
        String password = "LiveSuitePassword123!";

        LivePersona alice = new LivePersona(baseUrl, "alice-" + runId + "@example.com", "Alice Live");
        LivePersona bob = new LivePersona(baseUrl, "bob-" + runId + "@example.com", "Bob Live");
        LivePersona mallory = new LivePersona(baseUrl, "mallory-" + runId + "@example.com", "Mallory Live");

        // 0. Health probe
        HttpResponse<String> health = alice.get("/healthz");
        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"ok\"");

        // 1. Register and sign in Alice, Bob, Mallory
        String aliceId = alice.signupAndLogin(password);
        String bobId = bob.signupAndLogin(password);
        mallory.signupAndLogin(password);
        assertThat(aliceId).startsWith("usr_");
        assertThat(bobId).startsWith("usr_");

        // 2. Alice uploads a .txt document
        String docId = alice.uploadTextDocument(SECRET_FILENAME, SECRET_PAYLOAD);
        assertThat(docId).startsWith("doc_");

        // 3. Mallory sweeps all document-ID routes -> 404/403, zero metadata/byte leakage
        mallory.assertDeniedNoLeak("GET", "/d/" + docId, null, null);
        mallory.assertDeniedNoLeak("GET", "/d/" + docId + "/download", null, null);
        mallory.assertDeniedNoLeak("GET", "/d/" + docId + "/trail", null, null);
        mallory.assertDeniedNoLeak("POST", "/d/" + docId + "/grants",
                "application/x-www-form-urlencoded",
                "email=" + enc(mallory.email) + "&level=VIEW");
        mallory.assertDeniedNoLeak("POST", "/d/" + docId + "/grants/" + bobId + "/revoke",
                "application/x-www-form-urlencoded", "");
        mallory.assertDeniedNoLeak("POST", "/d/" + docId + "/delete",
                "application/x-www-form-urlencoded", "");
        mallory.assertDeniedNoLeak("GET", "/api/documents/" + docId, null, null);
        mallory.assertDeniedNoLeak("GET", "/api/documents/" + docId + "/view", null, null);
        mallory.assertDeniedNoLeak("GET", "/api/documents/{docId}/download".replace("{docId}", docId), null, null);
        mallory.assertDeniedNoLeak("GET", "/api/documents/" + docId + "/events", null, null);
        mallory.assertDeniedNoLeak("GET", "/api/documents/" + docId + "/grants", null, null);
        mallory.assertDeniedNoLeak("POST", "/api/documents/" + docId + "/grants",
                "application/json",
                "{\"email\":\"" + mallory.email + "\",\"level\":\"VIEW\"}");
        mallory.assertDeniedNoLeak("DELETE", "/api/documents/" + docId + "/grants/" + bobId, null, null);
        mallory.assertDeniedNoLeak("DELETE", "/api/documents/" + docId, null, null);

        // 4. Alice shares VIEW with Bob
        HttpResponse<String> shareView = alice.postJson("/api/documents/" + docId + "/grants",
                "{\"email\":\"" + bob.email + "\",\"level\":\"VIEW\"}");
        assertThat(shareView.statusCode()).isEqualTo(201);

        // 5. Bob can preview, CANNOT download (403), and CANNOT re-share with Mallory (403)
        HttpResponse<String> bobViewUi = bob.get("/d/" + docId);
        assertThat(bobViewUi.statusCode()).isEqualTo(200);
        assertThat(bobViewUi.body()).contains("VIEW ONLY");

        HttpResponse<String> bobViewApi = bob.get("/api/documents/" + docId + "/view");
        assertThat(bobViewApi.statusCode()).isEqualTo(200);
        assertThat(bobViewApi.body()).contains("\"canDownload\":false");

        assertThat(bob.get("/d/" + docId + "/download").statusCode()).isEqualTo(403);
        assertThat(bob.get("/api/documents/" + docId + "/download").statusCode()).isEqualTo(403);
        assertThat(bob.postJson("/api/documents/" + docId + "/grants",
                "{\"email\":\"" + mallory.email + "\",\"level\":\"VIEW\"}").statusCode()).isEqualTo(403);

        // 6. Alice upgrades Bob to DOWNLOAD
        HttpResponse<String> upgrade = alice.postJson("/api/documents/" + docId + "/grants",
                "{\"email\":\"" + bob.email + "\",\"level\":\"DOWNLOAD\"}");
        assertThat(upgrade.statusCode()).isEqualTo(201);

        // 7. Bob can now download original bytes
        HttpResponse<String> bobDownload = bob.get("/api/documents/" + docId + "/download");
        assertThat(bobDownload.statusCode()).isEqualTo(200);
        assertThat(bobDownload.body()).isEqualTo(SECRET_PAYLOAD);
        assertThat(bobDownload.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
        assertThat(bobDownload.headers().firstValue("Content-Disposition").orElse("")).startsWith("attachment;");

        // 8. Alice revokes Bob
        HttpResponse<String> revoke = alice.delete("/api/documents/" + docId + "/grants/" + bobId);
        assertThat(revoke.statusCode()).isEqualTo(204);

        // 9. Bob's SAME open session immediately loses access on all 4 content routes (404)
        for (String route : List.of(
                "/d/" + docId,
                "/d/" + docId + "/download",
                "/api/documents/" + docId + "/view",
                "/api/documents/" + docId + "/download")) {
            HttpResponse<String> revokedRes = bob.get(route);
            assertThat(revokedRes.statusCode()).as("Route %s after revoke", route).isEqualTo(404);
            assertThat(revokedRes.body()).doesNotContain(SECRET_FILENAME).doesNotContain(SECRET_PAYLOAD);
        }

        // 10. Alice reads her document's audit trail and verifies exact actions
        HttpResponse<String> eventsRes = alice.get("/api/documents/" + docId + "/events?size=50");
        assertThat(eventsRes.statusCode()).isEqualTo(200);
        JsonNode events = objectMapper.readTree(eventsRes.body()).get("events");
        List<String> actions = new java.util.ArrayList<>();
        events.forEach(ev -> actions.add(ev.get("action").asString()));

        assertThat(actions).contains("UPLOAD", "SHARE", "SHARE_UPDATED", "VIEW", "DOWNLOAD", "REVOKE", "ACCESS_DENIED");
        assertThat(actions.stream().filter("UPLOAD"::equals).count()).isEqualTo(1);
        assertThat(actions.stream().filter("SHARE"::equals).count()).isEqualTo(1);
        assertThat(actions.stream().filter("SHARE_UPDATED"::equals).count()).isEqualTo(1);
        assertThat(actions.stream().filter("REVOKE"::equals).count()).isEqualTo(1);

        // 11. Optional admin ledger verification when admin credentials are supplied
        String adminEmail = System.getProperty("tv.adminEmail", System.getenv("TV_ADMIN_EMAIL"));
        String adminPass = System.getProperty("tv.adminPassword", System.getenv("TV_ADMIN_PASSWORD"));
        if (adminEmail != null && !adminEmail.isBlank() && adminPass != null && !adminPass.isBlank()) {
            LivePersona admin = new LivePersona(baseUrl, adminEmail, "Admin");
            admin.login(adminPass);
            HttpResponse<String> verifyRes = admin.get("/api/admin/ledger/verify");
            assertThat(verifyRes.statusCode()).isEqualTo(200);
            assertThat(objectMapper.readTree(verifyRes.body()).get("valid").asBoolean()).isTrue();
        }
    }

    private static String normalizeBaseUrl(String raw) {
        return raw.endsWith("/") ? raw.substring(0, raw.length() - 1) : raw;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private final class LivePersona {
        private final String baseUrl;
        private final String email;
        private final String displayName;
        private final HttpClient client;

        LivePersona(String baseUrl, String email, String displayName) {
            this.baseUrl = baseUrl;
            this.email = email;
            this.displayName = displayName;
            this.client = HttpClient.newBuilder()
                    .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(15))
                    .build();
        }

        String signupAndLogin(String password) throws Exception {
            CsrfData csrf = fetchCsrf();
            String signupJson = objectMapper.writeValueAsString(Map.of(
                    "email", email,
                    "displayName", displayName,
                    "password", password));
            HttpResponse<String> signupRes = client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/signup"))
                            .header("Content-Type", "application/json")
                            .header(csrf.headerName(), csrf.token())
                            .POST(HttpRequest.BodyPublishers.ofString(signupJson))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(signupRes.statusCode()).isEqualTo(201);
            String userId = objectMapper.readTree(signupRes.body()).get("publicId").asString();
            login(password);
            return userId;
        }

        void login(String password) throws Exception {
            CsrfData csrf = fetchCsrf();
            String form = "email=" + enc(email) + "&password=" + enc(password);
            HttpResponse<String> loginRes = client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/login"))
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .header(csrf.headerName(), csrf.token())
                            .POST(HttpRequest.BodyPublishers.ofString(form))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(loginRes.statusCode()).isEqualTo(302);
            assertThat(loginRes.headers().firstValue("Location").orElse("")).doesNotContain("error");
        }

        String uploadTextDocument(String filename, String content) throws Exception {
            CsrfData csrf = fetchCsrf();
            String boundary = "----TrustVaultBoundary" + UUID.randomUUID().toString().replace("-", "");
            String part = "--" + boundary + "\r\n"
                    + "Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n"
                    + "Content-Type: text/plain\r\n\r\n"
                    + content + "\r\n"
                    + "--" + boundary + "--\r\n";
            HttpResponse<String> res = client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/api/documents"))
                            .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                            .header(csrf.headerName(), csrf.token())
                            .POST(HttpRequest.BodyPublishers.ofString(part))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(res.statusCode()).isEqualTo(201);
            return objectMapper.readTree(res.body()).get("publicId").asString();
        }

        HttpResponse<String> get(String path) throws Exception {
            return client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + path)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> postJson(String path, String json) throws Exception {
            CsrfData csrf = fetchCsrf();
            return client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + path))
                            .header("Content-Type", "application/json")
                            .header(csrf.headerName(), csrf.token())
                            .POST(HttpRequest.BodyPublishers.ofString(json))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> delete(String path) throws Exception {
            CsrfData csrf = fetchCsrf();
            return client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + path))
                            .header(csrf.headerName(), csrf.token())
                            .DELETE()
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        void assertDeniedNoLeak(String method, String path, String contentType, String body) throws Exception {
            HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUrl + path));
            if (!"GET".equals(method)) {
                CsrfData csrf = fetchCsrf();
                req.header(csrf.headerName(), csrf.token());
            }
            if (contentType != null) {
                req.header("Content-Type", contentType);
            }
            switch (method) {
                case "GET" -> req.GET();
                case "POST" -> req.POST(HttpRequest.BodyPublishers.ofString(body == null ? "" : body));
                case "DELETE" -> req.DELETE();
                default -> throw new IllegalArgumentException(method);
            }
            HttpResponse<String> res = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
            assertThat(res.statusCode()).as("%s %s status", method, path).isIn(403, 404);
            assertThat(res.body()).doesNotContain(SECRET_FILENAME).doesNotContain(SECRET_PAYLOAD);
        }

        private CsrfData fetchCsrf() throws Exception {
            HttpResponse<String> res = get("/api/csrf");
            assertThat(res.statusCode()).isEqualTo(200);
            JsonNode node = objectMapper.readTree(res.body());
            return new CsrfData(node.get("headerName").asString(), node.get("token").asString());
        }
    }

    private record CsrfData(String headerName, String token) {
    }
}
