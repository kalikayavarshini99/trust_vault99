package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.access.GrantStatus;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
import com.trustvault.vault.DocumentStatus;
import com.trustvault.vault.VaultDocument;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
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
class G4_OwnerAuthorizationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private GrantRepository grantRepository;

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
    void setupPersonas() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();

        alice = createUser("alice-g4-" + UUID.randomUUID() + "@example.com", "Alice", UserRole.USER);
        bob = createUser("bob-g4-" + UUID.randomUUID() + "@example.com", "Bob", UserRole.USER);
        mallory = createUser("mallory-g4-" + UUID.randomUUID() + "@example.com", "Mallory", UserRole.USER);
        User admin = userRepository.findByEmail("root@trustvault.test").orElseThrow();
        root = new VaultPrincipal(admin);
    }

    @Test
    void G4_strangerCannotDeleteAlicesDocumentViaUiOrApi() throws Exception {
        String docId = uploadAsAlice("owner-contract.txt", "Confidential contract bytes");

        MvcResult apiDelete = mockMvc.perform(delete("/api/documents/" + docId)
                        .with(user(mallory))
                        .with(csrf()))
                .andExpect(status().isNotFound())
                .andReturn();
        assertThat(apiDelete.getResponse().getContentAsString())
                .doesNotContain("owner-contract.txt")
                .doesNotContain("Confidential contract bytes");

        MvcResult uiDelete = mockMvc.perform(post("/d/" + docId + "/delete")
                        .with(user(mallory))
                        .with(csrf()))
                .andExpect(status().isNotFound())
                .andReturn();
        assertThat(uiDelete.getResponse().getContentAsString())
                .doesNotContain("owner-contract.txt")
                .doesNotContain("Confidential contract bytes");

        VaultDocument stillActive = documentRepository.findByPublicId(docId).orElseThrow();
        assertThat(stillActive.getStatus()).isEqualTo(DocumentStatus.ACTIVE);
    }

    @Test
    void T06_T07_strangerCannotRevokeGrantAndGranteeCannotReshare() throws Exception {
        String docId = uploadAsAlice("shared-plan.txt", "Quarterly numbers");

        // Alice shares VIEW with Bob
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // T06: Mallory tries to revoke Bob's grant -> 404, grant remains ACTIVE
        mockMvc.perform(delete("/api/documents/" + docId + "/grants/" + bob.publicId())
                        .with(user(mallory))
                        .with(csrf()))
                .andExpect(status().isNotFound());
        mockMvc.perform(post("/d/" + docId + "/grants/" + bob.publicId() + "/revoke")
                        .with(user(mallory))
                        .with(csrf()))
                .andExpect(status().isNotFound());
        assertThat(grantRepository.findByDocumentIdAndGranteeIdAndStatus(docId, bob.publicId(), GrantStatus.ACTIVE))
                .isPresent();

        // T07: Bob (grantee) tries to re-share with Mallory -> 403
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(bob))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(mallory.email())))
                .andExpect(status().isForbidden());
        assertThat(grantRepository.findByDocumentIdAndGranteeIdAndStatus(docId, mallory.publicId(), GrantStatus.ACTIVE))
                .isEmpty();

        // Self-share and unknown user rejected cleanly
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(alice.email())))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"nobody@example.com","level":"VIEW"}
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void T24_adminCanRevokeAndDeleteButCannotViewOrDownloadUnsharedContent() throws Exception {
        String docId = uploadAsAlice("private-note.txt", "Private note bytes");

        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // Admin has MANAGE only, never VIEW or DOWNLOAD without an explicit grant
        mockMvc.perform(get("/api/documents/" + docId).with(user(root)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/documents/" + docId + "/view").with(user(root)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/documents/" + docId + "/download").with(user(root)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/d/" + docId).with(user(root)))
                .andExpect(status().isForbidden());

        // Admin may perform MANAGE (revoke Bob's grant, then delete)
        mockMvc.perform(delete("/api/documents/" + docId + "/grants/" + bob.publicId())
                        .with(user(root))
                        .with(csrf()))
                .andExpect(status().isNoContent());

        mockMvc.perform(delete("/api/documents/" + docId).with(user(root)).with(csrf()))
                .andExpect(status().isNoContent());

        assertThat(documentRepository.findByPublicId(docId).orElseThrow().getStatus())
                .isEqualTo(DocumentStatus.DELETED);
    }

    private String uploadAsAlice(String filename, String body) throws Exception {
        MockMultipartFile file = new MockMultipartFile(
                "file", filename, "text/plain", body.getBytes(StandardCharsets.UTF_8));
        MvcResult result = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString()).get("publicId").asString();
    }

    private VaultPrincipal createUser(String email, String displayName, UserRole role) {
        User user = userRepository.insert(new User(
                PublicIdGenerator.newUserId(),
                email,
                passwordEncoder.encode("StrongPassword123!"),
                displayName,
                role,
                Instant.now()));
        return new VaultPrincipal(user);
    }
}
