package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.access.GrantRepository;
import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.config.VaultProperties;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.ledger.AuditLedger;
import com.trustvault.ledger.LedgerAction;
import com.trustvault.ledger.LedgerCheckpoint;
import com.trustvault.ledger.LedgerCheckpointStore;
import com.trustvault.ledger.LedgerEntry;
import com.trustvault.ledger.LedgerEvent;
import com.trustvault.ledger.LedgerMac;
import com.trustvault.ledger.LedgerOutcome;
import com.trustvault.ledger.LedgerVerificationResult;
import com.trustvault.ledger.LedgerVerifier;
import com.trustvault.vault.DocumentRepository;
import jakarta.servlet.http.Cookie;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.data.repository.Repository;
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
class G5_LedgerIntegrityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuditLedger auditLedger;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

    @Autowired
    private GrantRepository grantRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private LedgerMac ledgerMac;

    @Autowired
    private Clock clock;

    @Autowired
    private ObjectMapper objectMapper;

    private VaultPrincipal root;

    @BeforeEach
    void resetStateWithGenesis() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
        documentRepository.deleteAll();
        grantRepository.deleteAll();
        mongoTemplate.remove(new Query(), LedgerEvent.class);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        auditLedger.initGenesisIfAbsent();

        User admin = userRepository.findByEmail("root@trustvault.test").orElseThrow();
        root = new VaultPrincipal(admin);
    }

    @Test
    void everyActionWritesExactlyOneEventAndChainVerifies() throws Exception {
        // Genesis #0 exists
        assertThat(countEvents()).isEqualTo(1);

        // 1. USER_REGISTERED (+1)
        String aliceEmail = "alice-g5-" + UUID.randomUUID() + "@example.com";
        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","displayName":"Alice","password":"StrongPassword123!"}
                                """.formatted(aliceEmail)))
                .andExpect(status().isCreated());
        assertLastAction(2, LedgerAction.USER_REGISTERED, LedgerOutcome.ALLOWED);

        VaultPrincipal bob = createUser("bob-g5-" + UUID.randomUUID() + "@example.com", "Bob");
        VaultPrincipal mallory = createUser("mallory-g5-" + UUID.randomUUID() + "@example.com", "Mallory");

        // 2. LOGIN_FAILURE (+1)
        MvcResult csrfRes = mockMvc.perform(get("/api/csrf")).andExpect(status().isOk()).andReturn();
        Cookie preCookie = csrfRes.getResponse().getCookie("TV_SESSION");
        Map<?, ?> csrfBody = objectMapper.readValue(csrfRes.getResponse().getContentAsString(), Map.class);

        mockMvc.perform(post("/login")
                        .cookie(preCookie)
                        .header((String) csrfBody.get("headerName"), (String) csrfBody.get("token"))
                        .param("email", aliceEmail)
                        .param("password", "WrongPassword123!"))
                .andExpect(status().is3xxRedirection());
        assertLastAction(3, LedgerAction.LOGIN_FAILURE, LedgerOutcome.DENIED);

        // 3. LOGIN_SUCCESS (+1, never 2!)
        MvcResult loginRes = mockMvc.perform(post("/login")
                        .cookie(preCookie)
                        .header((String) csrfBody.get("headerName"), (String) csrfBody.get("token"))
                        .param("email", aliceEmail)
                        .param("password", "StrongPassword123!"))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        Cookie aliceCookie = loginRes.getResponse().getCookie("TV_SESSION");
        assertLastAction(4, LedgerAction.LOGIN_SUCCESS, LedgerOutcome.ALLOWED);

        // Refresh CSRF bound to Alice's rotated session
        MvcResult aliceCsrfRes = mockMvc.perform(get("/api/csrf").cookie(aliceCookie))
                .andExpect(status().isOk()).andReturn();
        Map<?, ?> aliceCsrf = objectMapper.readValue(aliceCsrfRes.getResponse().getContentAsString(), Map.class);

        // 4. UPLOAD (+1)
        MockMultipartFile file = new MockMultipartFile(
                "file", "audit-doc.txt", "text/plain", "SECRET_LEDGER_BODY".getBytes(StandardCharsets.UTF_8));
        MvcResult uploadRes = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token")))
                .andExpect(status().isCreated())
                .andReturn();
        String docId = objectMapper.readTree(uploadRes.getResponse().getContentAsString()).get("publicId").asString();
        assertLastAction(5, LedgerAction.UPLOAD, LedgerOutcome.ALLOWED);

        // 5. SHARE (+1)
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());
        assertLastAction(6, LedgerAction.SHARE, LedgerOutcome.ALLOWED);

        // 6. SHARE_UPDATED (+1)
        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"DOWNLOAD"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());
        assertLastAction(7, LedgerAction.SHARE_UPDATED, LedgerOutcome.ALLOWED);

        // 7. VIEW (+1)
        mockMvc.perform(get("/api/documents/" + docId + "/view").with(user(bob)))
                .andExpect(status().isOk());
        assertLastAction(8, LedgerAction.VIEW, LedgerOutcome.ALLOWED);

        // 8. DOWNLOAD (+1)
        MvcResult dlAsync = mockMvc.perform(get("/api/documents/" + docId + "/download").with(user(bob)))
                .andExpect(request().asyncStarted())
                .andReturn();
        mockMvc.perform(asyncDispatch(dlAsync)).andExpect(status().isOk());
        assertLastAction(9, LedgerAction.DOWNLOAD, LedgerOutcome.ALLOWED);

        // 9. ACCESS_DENIED (+1)
        mockMvc.perform(get("/api/documents/" + docId).with(user(mallory)))
                .andExpect(status().isNotFound());
        assertLastAction(10, LedgerAction.ACCESS_DENIED, LedgerOutcome.DENIED);

        // 10. REVOKE (+1)
        mockMvc.perform(delete("/api/documents/" + docId + "/grants/" + bob.publicId())
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token")))
                .andExpect(status().isNoContent());
        assertLastAction(11, LedgerAction.REVOKE, LedgerOutcome.ALLOWED);

        // 11. DELETE (+1)
        mockMvc.perform(delete("/api/documents/" + docId)
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token")))
                .andExpect(status().isNoContent());
        assertLastAction(12, LedgerAction.DELETE, LedgerOutcome.ALLOWED);

        // 12. LOGOUT (+1)
        mockMvc.perform(post("/logout")
                        .cookie(aliceCookie)
                        .header((String) aliceCsrf.get("headerName"), (String) aliceCsrf.get("token")))
                .andExpect(status().is3xxRedirection());
        assertLastAction(13, LedgerAction.LOGOUT, LedgerOutcome.ALLOWED);

        LedgerVerificationResult verification = auditLedger.verify();
        assertThat(verification.valid()).isTrue();
        assertThat(verification.totalEvents()).isEqualTo(13);
        assertThat(verification.latestSeq()).isEqualTo(12);
        assertThat(verification.summary()).isEqualTo("Verified through #12");
    }

    @Test
    void T15_noLedgerModificationRouteExistsAndAuditLedgerHasNoMutators() throws Exception {
        assertThat(Repository.class.isAssignableFrom(AuditLedger.class)).isFalse();

        List<String> mutatorMethods = Arrays.stream(AuditLedger.class.getDeclaredMethods())
                .map(Method::getName)
                .filter(name -> name.toLowerCase().contains("update")
                        || name.toLowerCase().contains("delete")
                        || name.toLowerCase().contains("save")
                        || name.toLowerCase().contains("remove"))
                .toList();
        assertThat(mutatorMethods).isEmpty();

        String docId = PublicIdGenerator.newDocumentId();
        for (String path : List.of(
                "/api/admin/ledger",
                "/api/admin/ledger/verify",
                "/api/documents/" + docId + "/events",
                "/admin/ledger",
                "/d/" + docId + "/trail")) {
            mockMvc.perform(put(path).with(user(root)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());
            mockMvc.perform(patch(path).with(user(root)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());
            mockMvc.perform(delete(path).with(user(root)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());
        }
    }

    @Test
    void T16_directDatabaseModificationIsDetectedAtExactBrokenSeq() {
        auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.UPLOAD,
                "doc_1", "one.txt", null, "ok", LedgerOutcome.ALLOWED, "127.0.0.1"));
        auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.SHARE,
                "doc_1", "one.txt", "usr_b", "VIEW", LedgerOutcome.ALLOWED, "127.0.0.1"));
        auditLedger.append(new LedgerEntry("usr_b", "b@example.com", LedgerAction.VIEW,
                "doc_1", "one.txt", null, "preview", LedgerOutcome.ALLOWED, "127.0.0.1"));

        assertThat(auditLedger.verify().valid()).isTrue();

        // Tamper with seq #2 directly in MongoDB
        mongoTemplate.updateFirst(
                Query.query(Criteria.where("seq").is(2L)),
                new Update().set("detail", "DOWNLOAD"),
                LedgerEvent.class);

        LedgerVerificationResult result = auditLedger.verify();
        assertThat(result.valid()).isFalse();
        assertThat(result.firstBrokenSeq()).isEqualTo(2L);
        assertThat(result.summary()).contains("Chain broken at #2");
    }

    @Test
    void T16b_tailTruncationAfterCheckpointIsDetectedFailClosed() {
        for (int i = 1; i <= 4; i++) {
            auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.VIEW,
                    "doc_1", "one.txt", null, "view-" + i, LedgerOutcome.ALLOWED, "127.0.0.1"));
        }
        LedgerVerificationResult clean = auditLedger.verify();
        assertThat(clean.valid()).isTrue();
        assertThat(clean.latestSeq()).isEqualTo(4L);

        // Attacker deletes newest tail events (#3, #4) leaving valid HMAC prefix 0..2
        mongoTemplate.remove(Query.query(Criteria.where("seq").gte(3L)), LedgerEvent.class);

        LedgerVerificationResult afterTruncate = auditLedger.verify();
        assertThat(afterTruncate.valid()).isFalse();
        assertThat(afterTruncate.firstBrokenSeq()).isEqualTo(3L);
        assertThat(afterTruncate.summary()).contains("Tail truncation detected after #2 (checkpoint expects #4)");
    }

    @Test
    void T16c_externalCheckpointFileAndTamperedCheckpointFailClosed(@TempDir Path tempDir) {
        Path cpFile = tempDir.resolve("ledger-checkpoint.dat");
        VaultProperties props = new VaultProperties();
        props.getLedgerCheckpoint().setFilePath(cpFile.toString());

        LedgerCheckpointStore extStore = new LedgerCheckpointStore(mongoTemplate, ledgerMac, props, clock);
        LedgerVerifier extVerifier = new LedgerVerifier(ledgerMac, extStore, clock);

        LedgerEvent e1 = auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.UPLOAD,
                "doc_ext", "ext.txt", null, "upload", LedgerOutcome.ALLOWED, "127.0.0.1"));
        LedgerEvent e2 = auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.VIEW,
                "doc_ext", "ext.txt", null, "view", LedgerOutcome.ALLOWED, "127.0.0.1"));
        extStore.recordCommitted(e1);
        extStore.recordCommitted(e2);

        assertThat(extVerifier.verify(mongoTemplate).valid()).isTrue();

        // Attacker deletes both primary checkpoint in Mongo AND tail event #2
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        mongoTemplate.remove(Query.query(Criteria.where("seq").gte(2L)), LedgerEvent.class);

        LedgerVerificationResult truncated = extVerifier.verify(mongoTemplate);
        assertThat(truncated.valid()).isFalse();
        assertThat(truncated.firstBrokenSeq()).isEqualTo(2L);
        assertThat(truncated.summary()).contains("Tail truncation detected after #1 (checkpoint expects #2)");

        // Tampered primary checkpoint HMAC fails closed
        mongoTemplate.insert(new LedgerCheckpoint(
                LedgerCheckpoint.PRIMARY_ID, 1L, "tampered_mac", Instant.now(), "bad_sig"));
        LedgerVerificationResult tampered = auditLedger.verify();
        assertThat(tampered.valid()).isFalse();
        assertThat(tampered.summary()).contains("Checkpoint HMAC invalid");
    }

    @Test
    void T16d_rogueNegativeSeqEventAndCheckpointRollbackAndForkAreDetected() {
        LedgerEvent e1 = auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.UPLOAD,
                "doc_r", "rogue.txt", null, "upload", LedgerOutcome.ALLOWED, "127.0.0.1"));
        LedgerEvent e2 = auditLedger.append(new LedgerEntry("usr_a", "a@example.com", LedgerAction.VIEW,
                "doc_r", "rogue.txt", null, "view", LedgerOutcome.ALLOWED, "127.0.0.1"));

        assertThat(auditLedger.verify().valid()).isTrue();

        // 1. Rogue negative-seq event injected directly into ledger_events
        LedgerEvent rogue = new LedgerEvent(
                -1L, Instant.now(), "usr_rogue", "rogue@example.com",
                LedgerAction.VIEW, "doc_r", "rogue.txt", null,
                "injected", LedgerOutcome.ALLOWED, "127.0.0.1",
                LedgerMac.GENESIS_PREV_MAC, "a".repeat(64));
        mongoTemplate.insert(rogue);
        LedgerVerificationResult withRogue = auditLedger.verify();
        assertThat(withRogue.valid()).isFalse();
        assertThat(withRogue.summary()).contains("Chain integrity compromised");

        mongoTemplate.remove(Query.query(Criteria.where("seq").is(-1L)), LedgerEvent.class);
        assertThat(auditLedger.verify().valid()).isTrue();

        // 2. Primary checkpoint rolled back from #2 to #1 even with valid HMAC
        Instant rollbackAt = Instant.now();
        String validRollbackSig = ledgerMac.computeCheckpointMac(e1.getSeq(), e1.getMac(), rollbackAt);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        mongoTemplate.insert(new LedgerCheckpoint(
                LedgerCheckpoint.PRIMARY_ID, e1.getSeq(), e1.getMac(), rollbackAt, validRollbackSig));

        LedgerVerificationResult rolledBack = auditLedger.verify();
        assertThat(rolledBack.valid()).isFalse();
        assertThat(rolledBack.summary()).contains("Primary ledger checkpoint rollback/staleness detected");

        // 3. Split-brain fork across primary and external checkpoint stores at seq #2
        Instant cpAt = Instant.now();
        String primarySig = ledgerMac.computeCheckpointMac(e2.getSeq(), e2.getMac(), cpAt);
        mongoTemplate.remove(new Query(), LedgerCheckpoint.class);
        mongoTemplate.insert(new LedgerCheckpoint(
                LedgerCheckpoint.PRIMARY_ID, e2.getSeq(), e2.getMac(), cpAt, primarySig));

        VaultProperties forkProps = new VaultProperties();
        java.io.File tmpFork = null;
        try {
            tmpFork = java.io.File.createTempFile("tv-fork-cp-", ".dat");
            forkProps.getLedgerCheckpoint().setFilePath(tmpFork.getAbsolutePath());
            String forkedHeadMac = "b".repeat(64);
            String forkedSig = ledgerMac.computeCheckpointMac(e2.getSeq(), forkedHeadMac, cpAt);
            java.nio.file.Files.writeString(
                    tmpFork.toPath(),
                    e2.getSeq() + "|" + forkedHeadMac + "|" + cpAt.toEpochMilli() + "|" + forkedSig + "\n");

            LedgerCheckpointStore forkStore = new LedgerCheckpointStore(mongoTemplate, ledgerMac, forkProps, clock);
            LedgerVerifier forkVerifier = new LedgerVerifier(ledgerMac, forkStore, clock);
            LedgerVerificationResult forkResult = forkVerifier.verify(mongoTemplate);
            assertThat(forkResult.valid()).isFalse();
            assertThat(forkResult.summary()).contains("Checkpoint fork detected at #2");
        } catch (java.io.IOException ex) {
            throw new RuntimeException(ex);
        } finally {
            if (tmpFork != null) {
                tmpFork.delete();
            }
        }
    }

    @Test
    void T17_fiftyParallelAppendsProduceContiguousSeq1Through50AndVerify() throws Exception {
        int threads = 50;
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Callable<LedgerEvent>> tasks = new ArrayList<>();

        for (int i = 0; i < threads; i++) {
            int idx = i;
            tasks.add(() -> {
                startGate.await();
                return auditLedger.append(new LedgerEntry(
                        "usr_load",
                        "load@example.com",
                        LedgerAction.VIEW,
                        "doc_parallel",
                        "parallel.txt",
                        null,
                        "worker-" + idx,
                        LedgerOutcome.ALLOWED,
                        "127.0.0.1"));
            });
        }

        List<Future<LedgerEvent>> futures = new ArrayList<>();
        for (Callable<LedgerEvent> task : tasks) {
            futures.add(pool.submit(task));
        }
        startGate.countDown();

        List<Long> appendedSeqs = new ArrayList<>();
        for (Future<LedgerEvent> future : futures) {
            appendedSeqs.add(future.get().getSeq());
        }
        pool.shutdown();

        assertThat(appendedSeqs).hasSize(50);
        assertThat(appendedSeqs).doesNotHaveDuplicates();
        for (long expected = 1L; expected <= 50L; expected++) {
            assertThat(appendedSeqs).contains(expected);
        }

        LedgerVerificationResult result = auditLedger.verify();
        assertThat(result.valid()).isTrue();
        assertThat(result.totalEvents()).isEqualTo(51L);
        assertThat(result.latestSeq()).isEqualTo(50L);
        assertThat(result.summary()).isEqualTo("Verified through #50");
    }

    @Test
    void T18_unauthorizedLedgerDisclosureRefused() throws Exception {
        VaultPrincipal alice = createUser("alice-t18-" + UUID.randomUUID() + "@example.com", "Alice");
        VaultPrincipal bob = createUser("bob-t18-" + UUID.randomUUID() + "@example.com", "Bob");
        VaultPrincipal mallory = createUser("mallory-t18-" + UUID.randomUUID() + "@example.com", "Mallory");

        MockMultipartFile file = new MockMultipartFile(
                "file", "trail-secret.txt", "text/plain", "TRAIL_SECRET".getBytes(StandardCharsets.UTF_8));
        MvcResult upload = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        String docId = objectMapper.readTree(upload.getResponse().getContentAsString()).get("publicId").asString();

        mockMvc.perform(post("/api/documents/" + docId + "/grants")
                        .with(user(alice))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","level":"VIEW"}
                                """.formatted(bob.email())))
                .andExpect(status().isCreated());

        // Mallory gets 404 on document trail
        mockMvc.perform(get("/d/" + docId + "/trail").with(user(mallory)))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/documents/" + docId + "/events").with(user(mallory)))
                .andExpect(status().isNotFound());

        // Grantee Bob gets 403 on document trail and admin ledger
        mockMvc.perform(get("/d/" + docId + "/trail").with(user(bob)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/documents/" + docId + "/events").with(user(bob)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/ledger").with(user(bob)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/ledger/verify").with(user(bob)))
                .andExpect(status().isForbidden());

        // Owner Alice can read her doc's trail, but gets 403 on admin ledger
        mockMvc.perform(get("/d/" + docId + "/trail").with(user(alice)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/documents/" + docId + "/events").with(user(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events").isNotEmpty());
        mockMvc.perform(get("/admin/ledger").with(user(alice)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/ledger/verify").with(user(alice)))
                .andExpect(status().isForbidden());

        // Admin root can read and verify full ledger
        mockMvc.perform(get("/admin/ledger").with(user(root)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/ledger/verify").with(user(root)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void viewAndDownloadFailClosed503WhenLedgerAppendFails() throws Exception {
        VaultPrincipal alice = createUser("alice-failclosed-" + UUID.randomUUID() + "@example.com", "Alice");
        MockMultipartFile file = new MockMultipartFile(
                "file", "failclosed.txt", "text/plain", "MUST_NOT_LEAK_503".getBytes(StandardCharsets.UTF_8));
        MvcResult upload = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        String docId = objectMapper.readTree(upload.getResponse().getContentAsString()).get("publicId").asString();

        // Simulate missing genesis/ledger failure so AuditLedger.append throws
        mongoTemplate.remove(new Query(), LedgerEvent.class);

        try {
            MvcResult viewRes = mockMvc.perform(get("/api/documents/" + docId + "/view").with(user(alice)))
                    .andExpect(status().isServiceUnavailable())
                    .andReturn();
            assertThat(viewRes.getResponse().getContentAsString()).doesNotContain("MUST_NOT_LEAK_503");

            MvcResult dlRes = mockMvc.perform(get("/api/documents/" + docId + "/download").with(user(alice)))
                    .andExpect(status().isServiceUnavailable())
                    .andReturn();
            assertThat(dlRes.getResponse().getContentAsString()).doesNotContain("MUST_NOT_LEAK_503");
        } finally {
            auditLedger.initGenesisIfAbsent();
        }
    }

    private long countEvents() {
        return mongoTemplate.count(new Query(), LedgerEvent.class);
    }

    private void assertLastAction(long expectedTotalCount, LedgerAction expectedAction, LedgerOutcome expectedOutcome) {
        assertThat(countEvents()).isEqualTo(expectedTotalCount);
        LedgerEvent latest = mongoTemplate.findOne(
                new Query().with(Sort.by(Sort.Direction.DESC, "seq")).limit(1),
                LedgerEvent.class);
        assertThat(latest).isNotNull();
        assertThat(latest.getSeq()).isEqualTo(expectedTotalCount - 1L);
        assertThat(latest.getAction()).isEqualTo(expectedAction);
        assertThat(latest.getOutcome()).isEqualTo(expectedOutcome);
        assertThat(latest.getPrevMac()).hasSize(64);
        assertThat(latest.getMac()).hasSize(64);
        assertThat(LedgerMac.GENESIS_PREV_MAC).hasSize(64);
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
