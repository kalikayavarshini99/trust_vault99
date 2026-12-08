package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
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
import org.springframework.data.mongodb.gridfs.GridFsTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class G1_UnauthorizedAccessTest {

    private static final String SECRET_FILENAME = "alice-confidential-board-deck.txt";
    private static final String SECRET_BYTES = "TOP_SECRET_ALICE_CONFIDENTIAL_PAYLOAD_99182";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private GridFsTemplate gridFsTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private ObjectMapper objectMapper;

    private VaultPrincipal alice;
    private VaultPrincipal mallory;

    @BeforeEach
    void setupPersonas() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();

        alice = createUser("alice-" + UUID.randomUUID() + "@example.com", "Alice", UserRole.USER);
        mallory = createUser("mallory-" + UUID.randomUUID() + "@example.com", "Mallory", UserRole.USER);
    }

    @Test
    void T01_T02_strangerGetsIdentical404OnUiAndApiWithoutLeakingMetadataOrBytes() throws Exception {
        String docId = uploadAsAlice();

        // Owner can view metadata via UI and API
        mockMvc.perform(get("/d/" + docId).with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(SECRET_FILENAME)));

        mockMvc.perform(get("/api/documents/" + docId).with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicId").value(docId))
                .andExpect(jsonPath("$.fileName").value(SECRET_FILENAME));

        // Mutated and malformed IDs
        String mutatedId = docId.substring(0, docId.length() - 1) + (docId.endsWith("A") ? "B" : "A");
        String malformedId = "not-a-valid-doc-id";
        String missingId = PublicIdGenerator.newDocumentId();

        // Mallory UI: 404 identical body, no filename/bytes leaked
        String uiRealBody = assertUi404NoLeak("/d/" + docId, mallory);
        String uiMutatedBody = assertUi404NoLeak("/d/" + mutatedId, mallory);
        String uiMalformedBody = assertUi404NoLeak("/d/" + malformedId, mallory);
        String uiMissingBody = assertUi404NoLeak("/d/" + missingId, mallory);
        assertThat(uiRealBody).isEqualTo(uiMissingBody);
        assertThat(uiMutatedBody).isEqualTo(uiMissingBody);
        assertThat(uiMalformedBody).isEqualTo(uiMissingBody);

        // Mallory API: 404 identical JSON body, no filename/bytes leaked
        String apiRealBody = assertApi404NoLeak("/api/documents/" + docId, mallory);
        String apiMutatedBody = assertApi404NoLeak("/api/documents/" + mutatedId, mallory);
        String apiMalformedBody = assertApi404NoLeak("/api/documents/" + malformedId, mallory);
        String apiMissingBody = assertApi404NoLeak("/api/documents/" + missingId, mallory);
        assertThat(apiRealBody).isEqualTo(apiMissingBody);
        assertThat(apiMutatedBody).isEqualTo(apiMissingBody);
        assertThat(apiMalformedBody).isEqualTo(apiMissingBody);
    }

    @Test
    void T23_deletedDocumentReturns404EvenForOwnerAndRemovesGridFsBytes() throws Exception {
        String docId = uploadAsAlice();
        VaultDocument beforeDelete = documentRepository.findByPublicId(docId).orElseThrow();

        mockMvc.perform(post("/d/" + docId + "/delete").with(user(alice)).with(csrf()))
                .andExpect(status().is3xxRedirection());

        assertUi404NoLeak("/d/" + docId, alice);
        assertApi404NoLeak("/api/documents/" + docId, alice);
        assertThat(gridFsTemplate.findOne(Query.query(Criteria.where("_id").is(beforeDelete.getGridFsId()))))
                .isNull();
    }

    @Test
    void uploadingHtmlRenamedToPdfIsRejectedOnUiAndApi() throws Exception {
        MockMultipartFile fakePdf = new MockMultipartFile(
                "file",
                "evil.pdf",
                "application/pdf",
                "<html><script>alert(1)</script></html>".getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/upload").file(fakePdf).with(user(alice)).with(csrf()))
                .andExpect(status().isBadRequest());

        mockMvc.perform(multipart("/api/documents").file(fakePdf).with(user(alice)).with(csrf()))
                .andExpect(status().isBadRequest());
    }

    private String uploadAsAlice() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
                "file",
                SECRET_FILENAME,
                "text/plain",
                SECRET_BYTES.getBytes(StandardCharsets.UTF_8));

        MvcResult result = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();

        JsonNode node = objectMapper.readTree(result.getResponse().getContentAsString());
        return node.get("publicId").asString();
    }

    private String assertUi404NoLeak(String path, VaultPrincipal actor) throws Exception {
        MvcResult result = mockMvc.perform(get(path).with(user(actor)))
                .andExpect(status().isNotFound())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        assertThat(body).doesNotContain(SECRET_FILENAME).doesNotContain(SECRET_BYTES);
        return body;
    }

    private String assertApi404NoLeak(String path, VaultPrincipal actor) throws Exception {
        MvcResult result = mockMvc.perform(get(path).with(user(actor)))
                .andExpect(status().isNotFound())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        assertThat(body).doesNotContain(SECRET_FILENAME).doesNotContain(SECRET_BYTES);
        return body;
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
