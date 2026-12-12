package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.access.GrantStatus;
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
import com.trustvault.vault.StarredRepository;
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
class PersonalVaultStarTrashRenameTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private GrantRepository grantRepository;

    @Autowired
    private StarredRepository starredRepository;

    @Autowired
    private GridFsTemplate gridFsTemplate;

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

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();
        starredRepository.deleteAll();
        mongoTemplate.remove(new Query(), LedgerEvent.class);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        auditLedger.initGenesisIfAbsent();

        alice = createUser("alice-vault-" + UUID.randomUUID() + "@example.com", "Alice");
        bob = createUser("bob-vault-" + UUID.randomUUID() + "@example.com", "Bob");
        mallory = createUser("mallory-vault-" + UUID.randomUUID() + "@example.com", "Mallory");
    }

    @Test
    void starredIsolationRenameRulesAndTrashRestorePurgeEnforceGatesAndAudit() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
                "file", "roadmap.txt", "text/plain", "CONFIDENTIAL_ROADMAP_BODY".getBytes(StandardCharsets.UTF_8));
        MvcResult uploadRes = mockMvc.perform(multipart("/api/documents")
                        .file(file).with(user(alice)).with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        String docId = objectMapper.readTree(uploadRes.getResponse().getContentAsString()).get("publicId").asString();

        // Owner renames cleanly; extension mismatch rejected; Bob/Mallory cannot rename
        mockMvc.perform(post("/api/documents/" + docId + "/rename")
                        .with(user(alice)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fileName\":\"roadmap-v2.txt\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("roadmap-v2.txt")));

        mockMvc.perform(post("/api/documents/" + docId + "/rename")
                        .with(user(alice)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fileName\":\"roadmap-v2.html\"}"))
                .andExpect(status().isBadRequest());

        // Share DOWNLOAD with Bob -> Bob stars independently without affecting Alice; Mallory cannot star (404)
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + bob.email() + "\",\"level\":\"DOWNLOAD\"}"))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/documents/" + docId + "/rename")
                        .with(user(bob)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fileName\":\"hacked.txt\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/documents/" + docId + "/star").with(user(alice)).with(csrf()))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/documents/" + docId + "/star").with(user(bob)).with(csrf()))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/documents/" + docId + "/star").with(user(mallory)).with(csrf()))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/starred").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("roadmap-v2.txt")));

        // Bob unstarring does NOT delete Alice's file
        mockMvc.perform(delete("/api/documents/" + docId + "/star").with(user(bob)).with(csrf()))
                .andExpect(status().isNoContent());
        assertThat(documentRepository.findByPublicId(docId).orElseThrow().getStatus()).isEqualTo(DocumentStatus.ACTIVE);

        // Recipient Bob CANNOT trash owner's file (403)
        mockMvc.perform(post("/api/documents/" + docId + "/trash").with(user(bob)).with(csrf()))
                .andExpect(status().isForbidden());

        // Alice moves doc to Trash -> active share revoked, doc hidden from My Files/Starred, inaccessible via old URLs, GridFS preserved
        mockMvc.perform(post("/d/" + docId + "/trash").with(user(alice)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/documents"));

        VaultDocument trashed = documentRepository.findByPublicId(docId).orElseThrow();
        assertThat(trashed.getStatus()).isEqualTo(DocumentStatus.TRASHED);
        assertThat(gridFsTemplate.findOne(Query.query(Criteria.where("_id").is(trashed.getGridFsId())))).isNotNull();
        assertThat(grantRepository.findByDocumentIdAndGranteeIdAndStatus(docId, bob.publicId(), GrantStatus.ACTIVE)).isEmpty();

        mockMvc.perform(get("/d/" + docId).with(user(alice))).andExpect(status().isNotFound());
        mockMvc.perform(get("/d/" + docId).with(user(bob))).andExpect(status().isNotFound());
        mockMvc.perform(get("/api/documents/" + docId + "/download").with(user(bob))).andExpect(status().isNotFound());
        mockMvc.perform(get("/documents").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("roadmap-v2.txt"))));

        // Trash is owner-private: Bob and Mallory see empty Trash & cannot restore Alice's doc
        mockMvc.perform(get("/trash").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("roadmap-v2.txt"))));
        mockMvc.perform(post("/api/documents/" + docId + "/restore").with(user(bob)).with(csrf()))
                .andExpect(status().isNotFound());
        mockMvc.perform(post("/api/documents/" + docId + "/restore").with(user(mallory)).with(csrf()))
                .andExpect(status().isNotFound());

        // Alice restores doc -> returns to ACTIVE, but Bob's previous grant stays REVOKED!
        mockMvc.perform(post("/d/" + docId + "/restore").with(user(alice)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/trash"));
        mockMvc.perform(get("/d/" + docId).with(user(alice))).andExpect(status().isOk());
        mockMvc.perform(get("/d/" + docId).with(user(bob))).andExpect(status().isNotFound());

        // Trash again and permanently purge -> GridFS bytes erased
        mockMvc.perform(post("/api/documents/" + docId + "/trash").with(user(alice)).with(csrf()))
                .andExpect(status().isNoContent());
        mockMvc.perform(delete("/api/documents/" + docId + "/purge").with(user(bob)).with(csrf()))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/api/documents/" + docId + "/purge").with(user(alice)).with(csrf()))
                .andExpect(status().isNoContent());

        assertThat(documentRepository.findByPublicId(docId).orElseThrow().getStatus()).isEqualTo(DocumentStatus.DELETED);
        assertThat(gridFsTemplate.findOne(Query.query(Criteria.where("_id").is(trashed.getGridFsId())))).isNull();
        assertThat(auditLedger.verify().valid()).isTrue();
    }

    private VaultPrincipal createUser(String email, String displayName) {
        User u = userRepository.insert(new User(
                PublicIdGenerator.newUserId(),
                email,
                passwordEncoder.encode("StrongPassword123!"),
                displayName,
                UserRole.USER,
                Instant.now()));
        return new VaultPrincipal(u);
    }
}
