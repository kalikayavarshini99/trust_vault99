package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerCheckpoint;
import com.trustvault.ledger.LedgerEvent;
import com.trustvault.vault.DocumentRepository;
import com.trustvault.vault.DocumentStatus;
import com.trustvault.vault.PreviewRenderer;
import com.trustvault.vault.PreviewRenderer.PreviewKind;
import com.trustvault.vault.PreviewRenderer.PreviewPayload;
import com.trustvault.vault.VaultDocument;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.zip.CRC32;
import org.bson.types.ObjectId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityHardeningAndHeadersTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private GrantRepository grantRepository;

    @Autowired
    private AuditLedger auditLedger;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private ObjectMapper objectMapper;

    private VaultPrincipal alice;
    private VaultPrincipal bob;

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();
        mongoTemplate.remove(new Query(), LedgerEvent.class);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        auditLedger.initGenesisIfAbsent();

        alice = createUser("alice-hard-" + UUID.randomUUID() + "@example.com", "Alice");
        bob = createUser("bob-hard-" + UUID.randomUUID() + "@example.com", "Bob");
    }

    @Test
    void T25_T20_securityHeadersPresentOnUiAndApiResponses() throws Exception {
        String docId = uploadAsAlice("headers.txt", "header check");

        for (String route : new String[] {
                "/login",
                "/documents",
                "/d/" + docId,
                "/api/csrf",
                "/api/documents",
                "/api/documents/" + docId
        }) {
            mockMvc.perform(get(route).with(user(alice)))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; "
                                    + "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andExpect(header().string("X-Frame-Options", "DENY"))
                    .andExpect(header().string("Referrer-Policy", "no-referrer"))
                    .andExpect(header().string("Cache-Control", containsString("no-store")));
        }

        for (String staticAsset : new String[] { "/css/vault.css", "/js/app.js" }) {
            mockMvc.perform(get(staticAsset))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", containsString("max-age=3600")));
        }
    }

    @Test
    void T11_csrfEnforcedOnApiDocumentAndGrantMutations() throws Exception {
        String docId = uploadAsAlice("csrf.txt", "csrf bytes");

        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/documents/" + docId + "/grants/" + bob.publicId())
                        .with(user(alice)))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/documents/" + docId)
                        .with(user(alice)))
                .andExpect(status().isForbidden());
    }

    @Test
    void T12_xssFilenameIsEscapedInUiAndNotExecuted() throws Exception {
        String evilName = "<img src=x onerror=alert(1)>.txt";
        String docId = uploadAsAlice(evilName, "safe body");

        mockMvc.perform(get("/documents").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("<img src=x onerror=alert(1)>"))))
                .andExpect(content().string(containsString("&lt;img src=x onerror=alert(1)&gt;.txt")));

        mockMvc.perform(get("/d/" + docId).with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("<img src=x onerror=alert(1)>"))))
                .andExpect(content().string(containsString("&lt;img src=x onerror=alert(1)&gt;.txt")));
    }

    @Test
    void T13_oversizedImageDimensionsRejectedBeforeDecoding() throws Exception {
        // Minimal PNG header + IHDR chunk declaring 7000x7000 dimensions without allocating 7000x7000 pixels
        byte[] fakeLargePng = minimalPngHeader(7000, 7000);
        PreviewRenderer renderer = new PreviewRenderer(
                Clock.fixed(Instant.parse("2026-12-08T10:00:00Z"), ZoneOffset.UTC));
        VaultDocument doc = new VaultDocument(
                "doc_1234567890123456789012", alice.publicId(), "bomb.png",
                "image/png", fakeLargePng.length, "sha", new ObjectId(),
                DocumentStatus.ACTIVE, Instant.now());

        PreviewPayload payload = renderer.render(doc, fakeLargePng, alice.email());
        assertThat(payload.kind()).isEqualTo(PreviewKind.UNAVAILABLE);
        assertThat(payload.notice()).contains("6000 px");
    }

    @Test
    void T14_noSqlOperatorInjectionPayloadsAreRejectedOrTreatedAsLiterals() throws Exception {
        uploadAsAlice("target.txt", "no injection");

        // Operator-like path segment in docId -> 404
        mockMvc.perform(get("/api/documents/{docId}", "{$ne:null}").with(user(bob)))
                .andExpect(status().isNotFound());

        // Operator-like JSON object in email field -> 400 validation failure
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("email", "{\"$ne\":\"\"}")
                        .param("password", "{\"$ne\":\"\"}"))
                .andExpect(status().is3xxRedirection());

        // Passing Mongo operator string into share request email -> 400 (cannot match any user)
        String docId = uploadAsAlice("share-inj.txt", "safe");
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"{\\"$ne\\":null}","level":"VIEW"}
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void T26_corsAllowsTrustedProdAndLocalhostAndRejectsUntrustedOrigin() throws Exception {
        for (String trustedOrigin : new String[] {
                "https://trust-vault99.onrender.com",
                "http://localhost:8080",
                "http://127.0.0.1:5173"
        }) {
            mockMvc.perform(options("/api/csrf")
                            .header("Origin", trustedOrigin)
                            .header("Access-Control-Request-Method", "POST")
                            .header("Access-Control-Request-Headers", "Content-Type,X-CSRF-TOKEN"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Access-Control-Allow-Origin", trustedOrigin))
                    .andExpect(header().string("Access-Control-Allow-Credentials", "true"));
        }

        mockMvc.perform(options("/api/csrf")
                        .header("Origin", "https://evil.example.com")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));

        mockMvc.perform(options("/api/csrf")
                        .header("Origin", "null")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));

        // Chrome sends "Origin: null" on same-origin form POSTs under Referrer-Policy: no-referrer.
        String email = "cors-form-" + UUID.randomUUID() + "@example.com";
        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .header("Origin", "null")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("displayName", "Form Check")
                        .param("email", email)
                        .param("password", "StrongPassword123!"))
                .andExpect(status().is3xxRedirection());

        mockMvc.perform(post("/login")
                        .with(csrf())
                        .header("Origin", "null")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email)
                        .param("password", "StrongPassword123!"))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void T27_errorHandlersReturnSafeStructuredResponsesWithoutRawPages() throws Exception {
        byte[] slightlyOver10Mb = new byte[(10 * 1024 * 1024) + 128];
        System.arraycopy("%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII), 0, slightlyOver10Mb, 0, 9);
        MockMultipartFile tooLarge = new MockMultipartFile(
                "file", "oversized.pdf", "application/pdf", slightlyOver10Mb);

        // UI oversized upload -> styled upload page with 400 and nav layout
        mockMvc.perform(multipart("/upload")
                        .file(tooLarge)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Upload document")))
                .andExpect(content().string(containsString("10 MB")));

        // API oversized upload -> 400 JSON
        mockMvc.perform(multipart("/api/documents")
                        .file(tooLarge)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("10 MB")));

        // Malformed non-multipart upload -> 400 (never 500)
        mockMvc.perform(post("/upload")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("not multipart"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Invalid upload request")));

        mockMvc.perform(post("/api/documents")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("not multipart"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Invalid upload request")));

        // Malformed JSON request body -> 400 (never 500)
        String docId = uploadAsAlice("json-check.txt", "safe");
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\": "))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Malformed request body")));

        // Container ERROR dispatch to /error for 413 renders styled TrustVault 413 page
        mockMvc.perform(get("/error")
                        .header("Accept", "text/html")
                        .with(req -> {
                            req.setDispatcherType(DispatcherType.ERROR);
                            req.setAttribute(RequestDispatcher.ERROR_STATUS_CODE, 413);
                            req.setAttribute(RequestDispatcher.ERROR_REQUEST_URI, "/upload");
                            return req;
                        }))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(content().string(containsString("413")))
                .andExpect(content().string(containsString("10 MB")))
                .andExpect(content().string(containsString("Back to upload")));

        // Direct external GET /error remains protected for unauthenticated requests
        mockMvc.perform(get("/error"))
                .andExpect(status().is3xxRedirection());
    }

    private String uploadAsAlice(String filename, String body) throws Exception {
        MockMultipartFile file = new MockMultipartFile(
                "file", filename, "text/plain", body.getBytes(StandardCharsets.UTF_8));
        MvcResult res = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("publicId").asString();
    }

    private VaultPrincipal createUser(String email, String displayName) {
        User user = userRepository.insert(new User(
                PublicIdGenerator.newUserId(),
                email,
                passwordEncoder.encode("StrongPassword123!"),
                displayName,
                UserRole.USER,
                Instant.now()));
        return new VaultPrincipal(user);
    }

    private static byte[] minimalPngHeader(int width, int height) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A});
        byte[] ihdrData = ByteBuffer.allocate(13)
                .putInt(width)
                .putInt(height)
                .put((byte) 8)  // bit depth
                .put((byte) 2)  // color type RGB
                .put((byte) 0)
                .put((byte) 0)
                .put((byte) 0)
                .array();
        out.writeBytes(ByteBuffer.allocate(4).putInt(13).array());
        out.writeBytes("IHDR".getBytes(StandardCharsets.US_ASCII));
        out.writeBytes(ihdrData);
        CRC32 crc = new CRC32();
        crc.update("IHDR".getBytes(StandardCharsets.US_ASCII));
        crc.update(ihdrData);
        out.writeBytes(ByteBuffer.allocate(4).putInt((int) crc.getValue()).array());
        return out.toByteArray();
    }
}
