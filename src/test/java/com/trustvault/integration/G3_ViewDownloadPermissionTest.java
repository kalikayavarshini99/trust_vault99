package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import javax.imageio.ImageIO;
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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class G3_ViewDownloadPermissionTest {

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

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();

        alice = createUser("alice-g3-" + UUID.randomUUID() + "@example.com", "Alice");
        bob = createUser("bob-g3-" + UUID.randomUUID() + "@example.com", "Bob");
    }

    @Test
    void T03_T19_viewGranteeReceivesWatermarkedPreviewNeverOriginalBytesAndGets403OnDownloadUntilUpgraded()
            throws Exception {
        byte[] originalPng = createSamplePng(240, 120);
        String originalSha = sha256(originalPng);
        String filename = "Q3 board diagram.png";

        String docId = uploadAsAlice(filename, "image/png", originalPng);

        // Share VIEW with Bob
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // Bob can VIEW via UI (sees VIEW ONLY ribbon + watermark)
        mockMvc.perform(get("/d/" + docId).with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("VIEW ONLY")))
                .andExpect(content().string(containsString(bob.email())));

        // Bob can VIEW via API (receives re-encoded watermarked PNG, never original bytes)
        MvcResult apiView = mockMvc.perform(get("/api/documents/" + docId + "/view").with(user(bob)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.canDownload").value(false))
                .andExpect(jsonPath("$.watermark").value(containsString("VIEW ONLY")))
                .andReturn();

        JsonNode viewNode = objectMapper.readTree(apiView.getResponse().getContentAsString());
        String dataUri = viewNode.get("imageDataUris").get(0).asString();
        assertThat(dataUri).startsWith("data:image/png;base64,");
        byte[] renderedBytes = Base64.getDecoder().decode(dataUri.substring("data:image/png;base64,".length()));
        assertThat(sha256(renderedBytes)).isNotEqualTo(originalSha);

        // T03: Bob with VIEW gets 403 on BOTH UI and API download
        MvcResult uiDeny = mockMvc.perform(get("/d/" + docId + "/download").with(user(bob)))
                .andExpect(status().isForbidden())
                .andReturn();
        assertThat(uiDeny.getResponse().getContentAsByteArray()).isNotEqualTo(originalPng);

        MvcResult apiDeny = mockMvc.perform(get("/api/documents/" + docId + "/download").with(user(bob)))
                .andExpect(status().isForbidden())
                .andReturn();
        assertThat(apiDeny.getResponse().getContentAsByteArray()).isNotEqualTo(originalPng);

        // Upgrade Bob to DOWNLOAD
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"DOWNLOAD"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // Bob can now download original bytes with strict attachment & nosniff headers (T19)
        MvcResult asyncDownload = mockMvc.perform(get("/api/documents/" + docId + "/download")
                        .header("Range", "bytes=0-10")
                        .with(user(bob)))
                .andExpect(request().asyncStarted())
                .andReturn();

        MvcResult downloadRes = mockMvc.perform(asyncDispatch(asyncDownload))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "application/octet-stream"))
                .andExpect(header().string("Content-Disposition",
                        "attachment; filename*=UTF-8''Q3%20board%20diagram.png"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(header().string("Accept-Ranges", "none"))
                .andReturn();

        assertThat(downloadRes.getResponse().getContentAsByteArray()).isEqualTo(originalPng);
    }

    private String uploadAsAlice(String filename, String contentType, byte[] bytes) throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", filename, contentType, bytes);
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

    private static byte[] createSamplePng(int w, int h) throws Exception {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, w, h);
        g.setColor(Color.BLUE);
        g.fillRect(20, 20, w - 40, h - 40);
        g.dispose();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(img, "png", out);
        return out.toByteArray();
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
