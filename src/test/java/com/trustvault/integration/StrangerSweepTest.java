package com.trustvault.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRepository;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DocumentRepository;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.ObjectMapper;

/**
 * Verifies every mapped document-ID route is listed in the explicit sweep table
 * and never returns 2xx to an unrelated user (mallory).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class StrangerSweepTest {

    private record SweepRoute(HttpMethod method, String pattern) {
        String key() {
            return method.name() + " " + pattern;
        }
    }

    private static final List<SweepRoute> ROUTE_TABLE = List.of(
            new SweepRoute(HttpMethod.GET, "/d/{docId}"),
            new SweepRoute(HttpMethod.GET, "/d/{docId}/download"),
            new SweepRoute(HttpMethod.GET, "/d/{docId}/trail"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/rename"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/star"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/trash"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/restore"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/purge"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/grants"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/grants/{userId}/revoke"),
            new SweepRoute(HttpMethod.POST, "/d/{docId}/delete"),
            new SweepRoute(HttpMethod.GET, "/api/documents/{docId}"),
            new SweepRoute(HttpMethod.GET, "/api/documents/{docId}/view"),
            new SweepRoute(HttpMethod.GET, "/api/documents/{docId}/download"),
            new SweepRoute(HttpMethod.GET, "/api/documents/{docId}/events"),
            new SweepRoute(HttpMethod.POST, "/api/documents/{docId}/rename"),
            new SweepRoute(HttpMethod.POST, "/api/documents/{docId}/star"),
            new SweepRoute(HttpMethod.DELETE, "/api/documents/{docId}/star"),
            new SweepRoute(HttpMethod.POST, "/api/documents/{docId}/trash"),
            new SweepRoute(HttpMethod.POST, "/api/documents/{docId}/restore"),
            new SweepRoute(HttpMethod.DELETE, "/api/documents/{docId}/purge"),
            new SweepRoute(HttpMethod.GET, "/api/documents/{docId}/grants"),
            new SweepRoute(HttpMethod.POST, "/api/documents/{docId}/grants"),
            new SweepRoute(HttpMethod.DELETE, "/api/documents/{docId}/grants/{userId}"),
            new SweepRoute(HttpMethod.DELETE, "/api/documents/{docId}")
    );

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private DocumentRepository documentRepository;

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

        alice = createUser("alice-sweep-" + UUID.randomUUID() + "@example.com", "Alice");
        bob = createUser("bob-sweep-" + UUID.randomUUID() + "@example.com", "Bob");
        mallory = createUser("mallory-sweep-" + UUID.randomUUID() + "@example.com", "Mallory");
    }

    @Test
    void everyMappedDocIdRouteIsInTableAndNeverReturns2xxToMallory() throws Exception {
        Set<String> mappedDocRoutes = new TreeSet<>();
        handlerMapping.getHandlerMethods().forEach((info, handler) -> {
            Set<String> patterns = info.getPatternValues();
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : patterns) {
                if (pattern.contains("{docId}")) {
                    if (methods.isEmpty()) {
                        mappedDocRoutes.add("GET " + pattern);
                    } else {
                        for (RequestMethod m : methods) {
                            mappedDocRoutes.add(m.name() + " " + pattern);
                        }
                    }
                }
            }
        });

        Set<String> tableKeys = ROUTE_TABLE.stream()
                .map(SweepRoute::key)
                .collect(java.util.stream.Collectors.toCollection(TreeSet::new));

        assertThat(mappedDocRoutes)
                .as("Every mapped route with {docId} must be covered by StrangerSweepTest")
                .isSubsetOf(tableKeys);

        // Upload a secret document as Alice
        MockMultipartFile file = new MockMultipartFile(
                "file",
                "sweep-secret.txt",
                "text/plain",
                "SWEEP_SECRET_BYTES_112233".getBytes(StandardCharsets.UTF_8));
        MvcResult uploadResult = mockMvc.perform(multipart("/api/documents")
                        .file(file)
                        .with(user(alice))
                        .with(csrf()))
                .andReturn();
        assertThat(uploadResult.getResponse().getStatus()).isEqualTo(201);
        String docId = objectMapper.readTree(uploadResult.getResponse().getContentAsString())
                .get("publicId").asString();

        for (SweepRoute route : ROUTE_TABLE) {
            String path = route.pattern()
                    .replace("{docId}", docId)
                    .replace("{userId}", bob.publicId());

            MockHttpServletRequestBuilder req;
            if (route.method() == HttpMethod.GET) {
                req = get(path);
            } else if (route.method() == HttpMethod.POST) {
                req = post(path).with(csrf());
                if (path.startsWith("/api/") && path.endsWith("/grants")) {
                    req.contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email":"%s","level":"VIEW"}
                                    """.formatted(mallory.email()));
                } else if (path.startsWith("/api/") && path.endsWith("/rename")) {
                    req.contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"fileName":"renamed.txt"}
                                    """);
                } else if (path.endsWith("/grants")) {
                    req.param("email", mallory.email()).param("level", "VIEW");
                } else if (path.endsWith("/rename")) {
                    req.param("fileName", "renamed.txt");
                }
            } else if (route.method() == HttpMethod.DELETE) {
                req = delete(path).with(csrf());
            } else {
                throw new IllegalStateException("Unsupported method: " + route.method());
            }

            MvcResult res = mockMvc.perform(req.with(user(mallory))).andReturn();
            int status = res.getResponse().getStatus();
            assertThat(status)
                    .as("Stranger access on %s %s must not succeed (2xx)", route.method(), path)
                    .isIn(403, 404);
            assertThat(res.getResponse().getContentAsString())
                    .doesNotContain("sweep-secret.txt")
                    .doesNotContain("SWEEP_SECRET_BYTES_112233");
        }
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
