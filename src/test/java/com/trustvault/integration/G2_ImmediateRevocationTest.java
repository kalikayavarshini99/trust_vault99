package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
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
class G2_ImmediateRevocationTest {

    private static final String FILE_NAME = "board-briefing.txt";
    private static final String FILE_BYTES = "CONFIDENTIAL_BOARD_BRIEFING_BYTES_4412";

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
    private String bobEmail;
    private String bobId;

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();

        alice = createUser("alice-g2-" + UUID.randomUUID() + "@example.com", "Alice");
        VaultPrincipal bob = createUser("bob-g2-" + UUID.randomUUID() + "@example.com", "Bob");
        bobEmail = bob.email();
        bobId = bob.publicId();
    }

    @Test
    void T04_T05_T20_revocationTakesEffectOnVeryNextRequestInExistingSessionAcrossAllFourContentRoutes()
            throws Exception {
        String docId = uploadAsAlice();

        // Alice grants DOWNLOAD to Bob
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"DOWNLOAD"}
                                """.formatted(bobEmail)))
                .andExpect(status().isCreated());

        // Bob logs in ONCE and keeps this single TV_SESSION cookie open across revoke
        Cookie bobSession = loginAs(bobEmail, "StrongPassword123!");

        // Bob can access all four content routes before revocation, with Cache-Control: no-store
        mockMvc.perform(get("/d/" + docId).cookie(bobSession))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(content().string(containsString(FILE_NAME)));

        MvcResult uiDownloadAsync = mockMvc.perform(get("/d/" + docId + "/download").cookie(bobSession))
                .andExpect(request().asyncStarted())
                .andReturn();
        mockMvc.perform(asyncDispatch(uiDownloadAsync))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(content().string(FILE_BYTES));

        mockMvc.perform(get("/api/documents/" + docId + "/view").cookie(bobSession))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("no-store")));

        MvcResult apiDownloadAsync = mockMvc.perform(get("/api/documents/" + docId + "/download").cookie(bobSession))
                .andExpect(request().asyncStarted())
                .andReturn();
        mockMvc.perform(asyncDispatch(apiDownloadAsync))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(content().string(FILE_BYTES));

        // Alice revokes Bob's grant
        mockMvc.perform(delete("/api/documents/" + docId + "/grants/" + bobId)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isNoContent());

        // Bob's VERY NEXT request using the SAME open session fails with 404 on ALL 4 content routes
        assertRevoked404("/d/" + docId, bobSession);
        assertRevoked404("/d/" + docId + "/download", bobSession);
        assertRevoked404("/api/documents/" + docId + "/view", bobSession);
        assertRevoked404("/api/documents/" + docId + "/download", bobSession);
    }

    private void assertRevoked404(String path, Cookie sessionCookie) throws Exception {
        MvcResult result = mockMvc.perform(get(path).cookie(sessionCookie))
                .andExpect(status().isNotFound())
                .andReturn();
        assertThat(result.getResponse().getContentAsString())
                .doesNotContain(FILE_NAME)
                .doesNotContain(FILE_BYTES);
    }

    private Cookie loginAs(String email, String password) throws Exception {
        MvcResult csrfRes = mockMvc.perform(get("/api/csrf")).andExpect(status().isOk()).andReturn();
        Cookie preCookie = csrfRes.getResponse().getCookie("TV_SESSION");
        Map<?, ?> csrfBody = objectMapper.readValue(csrfRes.getResponse().getContentAsString(), Map.class);

        MvcResult loginRes = mockMvc.perform(post("/login")
                        .cookie(preCookie)
                        .header((String) csrfBody.get("headerName"), (String) csrfBody.get("token"))
                        .param("email", email)
                        .param("password", password))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"))
                .andReturn();
        return loginRes.getResponse().getCookie("TV_SESSION");
    }

    private String uploadAsAlice() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
                "file", FILE_NAME, "text/plain", FILE_BYTES.getBytes(StandardCharsets.UTF_8));
        MvcResult result = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString()).get("publicId").asString();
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
