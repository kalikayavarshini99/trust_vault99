package com.trustvault.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerCheckpoint;
import com.trustvault.ledger.LedgerEvent;
import com.trustvault.vault.DocumentRepository;
import jakarta.servlet.http.Cookie;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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
class TwoFactorAndAccountSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private LoginHistoryRepository loginHistoryRepository;

    @Autowired
    private AuditLedger auditLedger;

    @Autowired
    private TotpService totpService;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private ObjectMapper objectMapper;

    private String email;
    private String rawPassword;
    private VaultPrincipal principal;

    @BeforeEach
    void setup() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        loginHistoryRepository.deleteAll();
        mongoTemplate.remove(new Query(), LedgerEvent.class);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        auditLedger.initGenesisIfAbsent();

        email = "mfa-" + UUID.randomUUID() + "@example.com";
        rawPassword = "StrongMfaPassword!99";
        User created = userRepository.insert(new User(
                PublicIdGenerator.newUserId(),
                email,
                passwordEncoder.encode(rawPassword),
                "MFA Tester",
                UserRole.USER,
                Instant.now()));
        principal = new VaultPrincipal(created);
    }

    @Test
    void totpEnrollmentChallengeReplayDefenseRecoveryCodesAndMfaIsolation() throws Exception {
        // 1. Setup 2FA via API -> QR PNG data URI + encrypted pending secret in DB
        MvcResult setupRes = mockMvc.perform(post("/api/account/2fa/setup")
                        .with(user(principal)).with(csrf()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode setupJson = objectMapper.readTree(setupRes.getResponse().getContentAsString());
        String manualSecret = setupJson.get("manualSecret").asString();
        assertThat(setupJson.get("qrDataUri").asString()).startsWith("data:image/png;base64,");

        User stagedUser = userRepository.findByPublicId(principal.publicId()).orElseThrow();
        assertThat(stagedUser.isTotpEnabled()).isFalse();
        assertThat(stagedUser.getTotpPendingSecretEncrypted()).isNotBlank().doesNotContain(manualSecret);

        // 2. Confirm enrollment with current TOTP -> enables 2FA & returns 8 one-time recovery codes
        String validCode = totpService.computeCurrentCodeForSecret(manualSecret);
        MvcResult confirmRes = mockMvc.perform(post("/api/account/2fa/confirm")
                        .with(user(principal)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + validCode + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode confirmJson = objectMapper.readTree(confirmRes.getResponse().getContentAsString());
        assertThat(confirmJson.get("totpEnabled").asBoolean()).isTrue();
        List<String> recoveryCodes = objectMapper.convertValue(
                confirmJson.get("recoveryCodes"),
                objectMapper.getTypeFactory().constructCollectionType(List.class, String.class));
        assertThat(recoveryCodes).hasSize(8);

        // Secret is encrypted at rest and never returned on /api/account/profile
        User enabledUser = userRepository.findByPublicId(principal.publicId()).orElseThrow();
        assertThat(enabledUser.getTotpSecretEncrypted()).isNotBlank().doesNotContain(manualSecret);
        assertThat(enabledUser.getRecoveryCodeHashes()).allSatisfy(h -> assertThat(h).startsWith("{bcrypt}"));

        MvcResult profileRes = mockMvc.perform(get("/api/account/profile").with(user(principal)))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(profileRes.getResponse().getContentAsString())
                .doesNotContain(manualSecret)
                .doesNotContain("totpSecret");

        // 3. Real password login starts MFA-pending session -> blocks document APIs & UI
        Cookie mfaPendingCookie = loginStepOne(email, rawPassword);

        mockMvc.perform(get("/api/documents").cookie(mfaPendingCookie))
                .andExpect(status().isForbidden())
                .andExpect(content().string(containsString("Two-factor verification required")));
        mockMvc.perform(get("/documents").cookie(mfaPendingCookie))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login/2fa"));

        // 4. Wrong TOTP code fails and cannot unlock documents
        CsrfBundle pendingCsrf = fetchCsrf(mfaPendingCookie);
        mockMvc.perform(post("/api/auth/2fa/verify")
                        .cookie(pendingCsrf.cookie())
                        .header(pendingCsrf.headerName(), pendingCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"000000\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/documents").cookie(pendingCsrf.cookie()))
                .andExpect(status().isForbidden());

        // 5. Replay same TOTP code used at activation is ALSO rejected (lastUsedStep defense)
        mockMvc.perform(post("/api/auth/2fa/verify")
                        .cookie(pendingCsrf.cookie())
                        .header(pendingCsrf.headerName(), pendingCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + validCode + "\"}"))
                .andExpect(status().isForbidden());

        // 6. First single-use recovery code succeeds and unlocks protected APIs; reuse fails
        String firstRecovery = recoveryCodes.get(0);
        MvcResult verifyRec = mockMvc.perform(post("/api/auth/2fa/verify")
                        .cookie(pendingCsrf.cookie())
                        .header(pendingCsrf.headerName(), pendingCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + firstRecovery + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie verifiedCookie = verifyRec.getResponse().getCookie("TV_SESSION");
        assertThat(verifiedCookie).isNotNull();

        mockMvc.perform(get("/api/documents").cookie(verifiedCookie))
                .andExpect(status().isOk());

        // Reuse same recovery code in a new login must fail
        Cookie secondPending = loginStepOne(email, rawPassword);
        CsrfBundle secondCsrf = fetchCsrf(secondPending);
        mockMvc.perform(post("/api/auth/2fa/verify")
                        .cookie(secondCsrf.cookie())
                        .header(secondCsrf.headerName(), secondCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + firstRecovery + "\"}"))
                .andExpect(status().isForbidden());

        // Second unused recovery code works to complete login, then disable 2FA with password + recovery code
        mockMvc.perform(post("/api/auth/2fa/verify")
                        .cookie(secondCsrf.cookie())
                        .header(secondCsrf.headerName(), secondCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + recoveryCodes.get(1) + "\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/account/2fa/disable")
                        .with(user(principal)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + rawPassword + "\",\"code\":\"" + recoveryCodes.get(2) + "\"}"))
                .andExpect(status().isOk());
        assertThat(userRepository.findByPublicId(principal.publicId()).orElseThrow().isTotpEnabled()).isFalse();
        assertThat(auditLedger.verify().valid()).isTrue();
    }

    @Test
    void profilePhotoValidationActiveSessionRevocationAndAccountDeletionWork() throws Exception {
        // Reject disguised HTML photo upload; accept real PNG
        MockMultipartFile evilPhoto = new MockMultipartFile(
                "photo", "evil.png", "image/png", "<html><script>alert(1)</script></html>".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(multipart("/api/account/photo").file(evilPhoto).with(user(principal)).with(csrf()))
                .andExpect(status().isBadRequest());

        BufferedImage img = new BufferedImage(32, 32, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream pngOut = new ByteArrayOutputStream();
        ImageIO.write(img, "png", pngOut);
        MockMultipartFile validPhoto = new MockMultipartFile(
                "photo", "avatar.png", "image/png", pngOut.toByteArray());
        mockMvc.perform(multipart("/api/account/photo").file(validPhoto).with(user(principal)).with(csrf()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/account/photo").with(user(principal)))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Cache-Control", containsString("no-store")));

        // Login with two separate HTTP clients -> revoke session #1 from session #2
        Cookie session1 = loginNoMfa(email, rawPassword);
        Cookie session2 = loginNoMfa(email, rawPassword);

        MvcResult sessionsRes = mockMvc.perform(get("/api/account/sessions").cookie(session2))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode sessionsJson = objectMapper.readTree(sessionsRes.getResponse().getContentAsString());
        assertThat(sessionsJson.size()).isGreaterThanOrEqualTo(2);

        String handleToRevoke = null;
        for (JsonNode s : sessionsJson) {
            if (!s.get("current").asBoolean()) {
                handleToRevoke = s.get("handle").asString();
                break;
            }
        }
        assertThat(handleToRevoke).isNotNull();

        CsrfBundle csrf2 = fetchCsrf(session2);
        mockMvc.perform(delete("/api/account/sessions/" + handleToRevoke)
                        .cookie(csrf2.cookie())
                        .header(csrf2.headerName(), csrf2.token()))
                .andExpect(status().isNoContent());

        // Session #1 is immediately invalidated on next request
        mockMvc.perform(get("/api/documents").cookie(session1))
                .andExpect(status().isUnauthorized());

        // Account deletion requires valid password and deletes user cleanly
        mockMvc.perform(post("/api/account/delete")
                        .cookie(csrf2.cookie())
                        .header(csrf2.headerName(), csrf2.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"WrongPass!123\",\"code\":\"\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/account/delete")
                        .cookie(csrf2.cookie())
                        .header(csrf2.headerName(), csrf2.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + rawPassword + "\",\"code\":\"\"}"))
                .andExpect(status().isNoContent());

        assertThat(userRepository.findByPublicId(principal.publicId())).isEmpty();
        assertThat(auditLedger.verify().valid()).isTrue();
    }

    private Cookie loginStepOne(String userEmail, String password) throws Exception {
        CsrfBundle csrf = fetchCsrf(null);
        MvcResult res = mockMvc.perform(post("/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .param("email", userEmail)
                        .param("password", password))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login/2fa"))
                .andReturn();
        Cookie rotated = res.getResponse().getCookie("TV_SESSION");
        return rotated != null ? rotated : csrf.cookie();
    }

    private Cookie loginNoMfa(String userEmail, String password) throws Exception {
        CsrfBundle csrf = fetchCsrf(null);
        MvcResult res = mockMvc.perform(post("/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .param("email", userEmail)
                        .param("password", password))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"))
                .andReturn();
        Cookie rotated = res.getResponse().getCookie("TV_SESSION");
        return rotated != null ? rotated : csrf.cookie();
    }

    private CsrfBundle fetchCsrf(Cookie existing) throws Exception {
        var req = get("/api/csrf");
        if (existing != null) {
            req.cookie(existing);
        }
        MvcResult res = mockMvc.perform(req).andExpect(status().isOk()).andReturn();
        Map<?, ?> body = objectMapper.readValue(res.getResponse().getContentAsString(), Map.class);
        Cookie cookie = res.getResponse().getCookie("TV_SESSION");
        return new CsrfBundle(
                cookie != null ? cookie : existing,
                (String) body.get("headerName"),
                (String) body.get("token"));
    }

    private record CsrfBundle(Cookie cookie, String headerName, String token) {
    }
}
