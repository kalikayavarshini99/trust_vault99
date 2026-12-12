package com.trustvault.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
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
class Phase6UiRenderingTest {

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
    private VaultPrincipal mallory;
    private VaultPrincipal root;

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();
        mongoTemplate.remove(new Query(), LedgerEvent.class);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        auditLedger.initGenesisIfAbsent();

        alice = createUser("alice-ui-" + UUID.randomUUID() + "@example.com", "Alice Owner");
        bob = createUser("bob-ui-" + UUID.randomUUID() + "@example.com", "Bob Viewer");
        mallory = createUser("mallory-ui-" + UUID.randomUUID() + "@example.com", "Mallory Stranger");
        root = new VaultPrincipal(userRepository.findByEmail("root@trustvault.test").orElseThrow());
    }

    @Test
    void templatesContainNoThUtextOrInlineCssOrJs() throws IOException {
        Path templatesRoot = Path.of("src/main/resources/templates");
        List<Path> templates;
        try (Stream<Path> walk = Files.walk(templatesRoot)) {
            templates = walk.filter(p -> p.toString().endsWith(".html")).toList();
        }
        assertThat(templates).isNotEmpty();

        for (Path tpl : templates) {
            String html = Files.readString(tpl);
            assertThat(html).as("No th:utext in %s", tpl).doesNotContain("th:utext");
            assertThat(html).as("No inline <style> in %s", tpl).doesNotContain("<style");
            assertThat(html).as("No inline <script> without src in %s", tpl).doesNotContain("<script>");
            assertThat(html).as("No inline onclick in %s", tpl).doesNotContain("onclick=");
        }
    }

    @Test
    void allPagesRenderCleanlyForAnonymousAliceBobMalloryAndRoot() throws Exception {
        // Anonymous landing, login, signup (normal centered card, zero G-case labels on public/signup pages)
        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Your documents. Your rules. Your proof.")))
                .andExpect(content().string(containsString("Sample illustration")))
                .andExpect(content().string(containsString("Create an account")))
                .andExpect(content().string(containsString("/css/tokens.css")))
                .andExpect(content().string(containsString("/images/trustvault-icon.svg")))
                .andExpect(content().string(not(containsString("G1"))))
                .andExpect(content().string(not(containsString("G3"))))
                .andExpect(content().string(not(containsString("G4"))))
                .andExpect(content().string(not(containsString("G5"))));
        mockMvc.perform(get("/images/trustvault-icon.svg")).andExpect(status().isOk());
        mockMvc.perform(get("/images/trustvault-icon-32.png")).andExpect(status().isOk());
        mockMvc.perform(get("/images/trustvault-icon-192.png")).andExpect(status().isOk());
        mockMvc.perform(get("/css/tokens.css")).andExpect(status().isOk());
        mockMvc.perform(get("/fonts/space-grotesk-700.woff2")).andExpect(status().isOk());
        mockMvc.perform(get("/fonts/manrope-400.woff2")).andExpect(status().isOk());
        mockMvc.perform(get("/fonts/ibm-plex-mono-400.woff2")).andExpect(status().isOk());
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("auth-shell")))
                .andExpect(content().string(not(containsString("auth-page-shell"))))
                .andExpect(content().string(containsString("data-csrf-refresh")))
                .andExpect(content().string(containsString("data-password-toggle=\"password\"")))
                .andExpect(content().string(containsString("10–128 characters")))
                .andExpect(content().string(containsString("/js/app.js")));
        MvcResult signupRes = mockMvc.perform(get("/signup"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("auth-shell")))
                .andExpect(content().string(not(containsString("auth-page-shell"))))
                .andExpect(content().string(containsString("data-csrf-refresh")))
                .andExpect(content().string(containsString("data-password-toggle=\"password\"")))
                .andExpect(content().string(containsString("data-password-rules=\"signup-rules\"")))
                .andExpect(content().string(containsString("/js/app.js")))
                .andReturn();
        String signupWithoutCsrf = signupRes.getResponse().getContentAsString()
                .replaceAll("name=\"_csrf\"\\s+value=\"[^\"]+\"", "name=\"_csrf\" value=\"\"");
        assertThat(signupWithoutCsrf)
                .doesNotContain("G1")
                .doesNotContain("G2")
                .doesNotContain("G3")
                .doesNotContain("G4")
                .doesNotContain("G5");

        // Alice uploads and shares VIEW with Bob
        MockMultipartFile file = new MockMultipartFile(
                "file", "q3-memo.txt", "text/plain", "Hello Q3 memo".getBytes(StandardCharsets.UTF_8));
        MvcResult upload = mockMvc.perform(multipart("/api/documents")
                        .file(file).with(user(alice)).with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        String docId = objectMapper.readTree(upload.getResponse().getContentAsString()).get("publicId").asString();

        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // Alice pages (sees SENT notification)
        mockMvc.perform(get("/").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Documents you own")))
                .andExpect(content().string(containsString("Storage used")))
                .andExpect(content().string(containsString("You have 1 new notification")))
                .andExpect(content().string(containsString("q3-memo.txt")))
                .andExpect(content().string(not(containsString("Ledger integrity"))));
        mockMvc.perform(get("/settings").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(alice.publicId())))
                .andExpect(content().string(containsString("data-password-rules=\"settings-rules\"")));
        mockMvc.perform(get("/notifications").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("SENT")))
                .andExpect(content().string(containsString("q3-memo.txt")));
        mockMvc.perform(get("/documents").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("1 active")))
                .andExpect(content().string(containsString("You have 1 new notification")));
        mockMvc.perform(get("/starred").with(user(alice))).andExpect(status().isOk());
        mockMvc.perform(get("/trash").with(user(alice))).andExpect(status().isOk());
        mockMvc.perform(get("/camera").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("data-camera-root")));
        mockMvc.perform(get("/upload").with(user(alice))).andExpect(status().isOk());
        mockMvc.perform(get("/d/" + docId).with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Access permissions")))
                .andExpect(content().string(containsString("Document trail")));
        mockMvc.perform(get("/d/" + docId + "/trail").with(user(alice))).andExpect(status().isOk());
        mockMvc.perform(get("/activity").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(" IST")));

        // Bob (VIEW grantee) pages (sees RECEIVED notification)
        mockMvc.perform(get("/").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("You have 1 new notification")))
                .andExpect(content().string(containsString("q3-memo.txt")));
        mockMvc.perform(get("/notifications").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("RECEIVED")))
                .andExpect(content().string(containsString("q3-memo.txt")));
        mockMvc.perform(get("/shared").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("q3-memo.txt")));
        mockMvc.perform(get("/d/" + docId).with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("VIEW ONLY")))
                .andExpect(content().string(not(containsString("Access permissions"))))
                .andExpect(content().string(not(containsString("Delete document"))));

        // Mallory (stranger) sees zero notification leakage (G1)
        mockMvc.perform(get("/").with(user(mallory)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("q3-memo.txt"))))
                .andExpect(content().string(not(containsString("You have 1 new notification"))));
        mockMvc.perform(get("/notifications").with(user(mallory)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("q3-memo.txt"))));
        mockMvc.perform(get("/documents").with(user(mallory))).andExpect(status().isOk());
        mockMvc.perform(get("/shared").with(user(mallory))).andExpect(status().isOk());
        mockMvc.perform(get("/d/" + docId).with(user(mallory))).andExpect(status().isNotFound());

        // Bob marks notifications read; Alice's unread notification stays intact
        mockMvc.perform(post("/notifications/read?next=home").with(user(bob)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
        mockMvc.perform(get("/").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("You have 1 new notification"))));

        // Immediate revocation hides Bob's notification on next request (G2)
        mockMvc.perform(post("/d/" + docId + "/grants/" + bob.publicId() + "/revoke")
                        .with(user(alice)).with(csrf()))
                .andExpect(status().is3xxRedirection());
        mockMvc.perform(get("/notifications").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("q3-memo.txt"))));

        // Root (admin) pages
        mockMvc.perform(get("/").with(user(root)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Ledger integrity")))
                .andExpect(content().string(containsString("VERIFIED")));
        mockMvc.perform(get("/admin/ledger").with(user(root)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("HMAC chain verification")));
        mockMvc.perform(post("/admin/ledger/verify").with(user(root)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/admin/ledger"));
        mockMvc.perform(get("/d/" + docId).with(user(root))).andExpect(status().isForbidden());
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
}
