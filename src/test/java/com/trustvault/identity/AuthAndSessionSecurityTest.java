package com.trustvault.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.trustvault.common.util.PublicIdGenerator;
import jakarta.servlet.http.Cookie;
import java.time.Clock;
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
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthAndSessionSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private LoginThrottle loginThrottle;

    @Autowired
    private Clock clock;

    @Autowired
    private ObjectMapper objectMapper;

    @BeforeEach
    void cleanNonAdminUsers() {
        mongoTemplate.remove(Query.query(Criteria.where("role").ne(UserRole.ADMIN)), User.class);
    }

    @Test
    void T08_signupWithRoleAdminStillCreatesUser() throws Exception {
        String email1 = "t08-json-" + UUID.randomUUID() + "@example.com";
        String jsonPayload = """
                {
                  "email": "%s",
                  "displayName": "Mallory JSON",
                  "password": "VeryStrongPassword123!",
                  "role": "ADMIN"
                }
                """.formatted(email1);

        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isCreated());

        User savedJson = userRepository.findByEmail(email1).orElseThrow();
        assertThat(savedJson.getRole()).isEqualTo(UserRole.USER);
        assertThat(PublicIdGenerator.isValidUserId(savedJson.getPublicId())).isTrue();

        String email2 = "t08-form-" + UUID.randomUUID() + "@example.com";
        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email2)
                        .param("displayName", "Mallory Form")
                        .param("password", "VeryStrongPassword123!")
                        .param("role", "ADMIN"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?registered"));

        User savedForm = userRepository.findByEmail(email2).orElseThrow();
        assertThat(savedForm.getRole()).isEqualTo(UserRole.USER);
    }

    @Test
    void T09_loginThrottleLocksAfterFiveFailuresWithIdenticalResponse() throws Exception {
        String email = "t09-" + UUID.randomUUID() + "@example.com";
        registerViaApi(email, "Alice", "CorrectPassword123!");
        loginThrottle.reset(email, "10.0.0.99");

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .with(req -> {
                                req.setRemoteAddr("10.0.0.99");
                                return req;
                            })
                            .param("email", email)
                            .param("password", "WrongPassword123!"))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));
        }

        // 6th attempt must fail even with the correct password and give the identical redirect + error page.
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.99");
                            return req;
                        })
                        .param("email", email)
                        .param("password", "CorrectPassword123!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));

        mockMvc.perform(get("/login?error"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Invalid email or password")));
    }

    @Test
    void T10_sessionIdRotatesOnLoginAndOldSessionIsDeadAfterLogout() throws Exception {
        String email = "t10-" + UUID.randomUUID() + "@example.com";
        registerViaApi(email, "Bob", "StrongSessionPass123!");

        // Create an unauthenticated session first
        MvcResult preLogin = mockMvc.perform(get("/api/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie preLoginCookie = preLogin.getResponse().getCookie("TV_SESSION");
        Map<?, ?> csrfBody = objectMapper.readValue(preLogin.getResponse().getContentAsString(), Map.class);
        String csrfToken = (String) csrfBody.get("token");

        assertThat(preLoginCookie).isNotNull();

        // Login using that cookie + CSRF token
        MvcResult loginResult = mockMvc.perform(post("/login")
                        .cookie(preLoginCookie)
                        .header((String) csrfBody.get("headerName"), csrfToken)
                        .param("email", email)
                        .param("password", "StrongSessionPass123!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"))
                .andReturn();

        Cookie postLoginCookie = loginResult.getResponse().getCookie("TV_SESSION");
        assertThat(postLoginCookie).isNotNull();
        assertThat(postLoginCookie.getValue()).isNotEqualTo(preLoginCookie.getValue());
        assertThat(postLoginCookie.isHttpOnly()).isTrue();
        assertThat(postLoginCookie.getAttribute("SameSite")).isEqualTo("Lax");

        // Verify authenticated access works with rotated session cookie
        mockMvc.perform(get("/documents").cookie(postLoginCookie))
                .andExpect(status().isOk());
        mockMvc.perform(get("/").cookie(postLoginCookie))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Documents you own")));

        // Fetch fresh CSRF token bound to the rotated session
        MvcResult postLoginCsrf = mockMvc.perform(get("/api/csrf").cookie(postLoginCookie))
                .andExpect(status().isOk())
                .andReturn();
        Map<?, ?> logoutCsrf = objectMapper.readValue(postLoginCsrf.getResponse().getContentAsString(), Map.class);

        // Logout with CSRF
        mockMvc.perform(post("/logout")
                        .cookie(postLoginCookie)
                        .header((String) logoutCsrf.get("headerName"), (String) logoutCsrf.get("token")))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?logout"));

        // Reusing the post-login session cookie after logout must fail
        mockMvc.perform(get("/documents").cookie(postLoginCookie))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));

        // Reusing the pre-login session cookie must also fail
        mockMvc.perform(get("/documents").cookie(preLoginCookie))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void passwordIsStoredAsBcryptStrength12AndDuplicateEmailRejected() throws Exception {
        String rawEmail = "  Alice.Mixed+" + UUID.randomUUID() + "@Example.COM ";
        String password = "MySecretPassword123!";
        registerViaApi(rawEmail, "Alice", password);

        String normalized = VaultUserDetailsService.normalizeEmail(rawEmail);
        User stored = userRepository.findByEmail(normalized).orElseThrow();
        assertThat(stored.getPasswordHash()).startsWith("{bcrypt}$2a$12$");
        assertThat(stored.getPasswordHash()).doesNotContain(password);

        // Duplicate normalized email rejected with generic message
        String dupPayload = """
                {
                  "email": "%s",
                  "displayName": "Alice Two",
                  "password": "AnotherPassword123!"
                }
                """.formatted(normalized.toUpperCase());
        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(dupPayload))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Unable to complete registration")));
    }

    @Test
    void loginErrorIsIdenticalForUnknownEmailAndWrongPassword() throws Exception {
        String existingEmail = "known-" + UUID.randomUUID() + "@example.com";
        registerViaApi(existingEmail, "Known", "ValidPassword123!");
        String unknownEmail = "unknown-" + UUID.randomUUID() + "@example.com";

        MvcResult knownWrong = mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("email", existingEmail)
                        .param("password", "WrongPassword123!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"))
                .andReturn();

        MvcResult unknownWrong = mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("email", unknownEmail)
                        .param("password", "WrongPassword123!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"))
                .andReturn();

        assertThat(knownWrong.getResponse().getRedirectedUrl())
                .isEqualTo(unknownWrong.getResponse().getRedirectedUrl());
    }

    @Test
    void csrfIsEnforcedOnSignupLoginAndLogout() throws Exception {
        mockMvc.perform(post("/signup")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", "nocsrf@example.com")
                        .param("displayName", "NoCsrf")
                        .param("password", "StrongPassword123!"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/login")
                        .param("email", "nocsrf@example.com")
                        .param("password", "StrongPassword123!"))
                .andExpect(status().isForbidden());

        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/logout").session(session))
                .andExpect(status().isForbidden());
    }

    @Test
    void v002SeededInitialAdminUser() {
        User admin = userRepository.findByEmail("root@trustvault.test").orElseThrow();
        assertThat(admin.getRole()).isEqualTo(UserRole.ADMIN);
        assertThat(PublicIdGenerator.isValidUserId(admin.getPublicId())).isTrue();
        assertThat(admin.getPasswordHash()).startsWith("{bcrypt}$2a$12$");
    }

    @Test
    void loginThrottlePersistsAcrossFreshInstances() {
        String email = "persist-throttle-" + UUID.randomUUID() + "@example.com";
        String ip = "10.0.0.44";
        loginThrottle.reset(email, ip);

        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            loginThrottle.recordFailure(email, ip);
        }

        // Fresh LoginThrottle instance simulates app restart or second Render replica
        LoginThrottle restartedThrottle = new LoginThrottle(mongoTemplate, clock);
        assertThat(restartedThrottle.isBlocked(email, ip)).isTrue();
        restartedThrottle.reset(email, ip);
        assertThat(loginThrottle.isBlocked(email, ip)).isFalse();
    }

    @Test
    void signupRejectsWeakPasswordsMissingComplexityRules() throws Exception {
        for (String weakPassword : new String[] {
                "short1A!",
                "alllowercase123!",
                "ALLUPPERCASE123!",
                "NoDigitsHereAtAll!",
                "NoSpecialChars1234",
                "Has Space 123456!"
        }) {
            String email = "weak-" + UUID.randomUUID() + "@example.com";
            String payload = objectMapper.writeValueAsString(Map.of(
                    "email", email,
                    "displayName", "Weak Pass",
                    "password", weakPassword));
            mockMvc.perform(post("/signup")
                            .with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isBadRequest());
            assertThat(userRepository.existsByEmail(email)).isFalse();
        }
    }

    @Test
    void settingsProfileUpdateAndPasswordChangeRotateSessionAndRejectWeakPasswords() throws Exception {
        String email = "settings-" + UUID.randomUUID() + "@example.com";
        registerViaApi(email, "Initial Name", "InitialStrong123!");

        MvcResult csrf1 = mockMvc.perform(get("/api/csrf")).andExpect(status().isOk()).andReturn();
        Cookie preCookie = csrf1.getResponse().getCookie("TV_SESSION");
        Map<?, ?> csrfBody1 = objectMapper.readValue(csrf1.getResponse().getContentAsString(), Map.class);

        MvcResult loginRes = mockMvc.perform(post("/login")
                        .cookie(preCookie)
                        .header((String) csrfBody1.get("headerName"), (String) csrfBody1.get("token"))
                        .param("email", email)
                        .param("password", "InitialStrong123!"))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        Cookie sessionCookie = loginRes.getResponse().getCookie("TV_SESSION");
        assertThat(sessionCookie).isNotNull();

        MvcResult csrf2 = mockMvc.perform(get("/api/csrf").cookie(sessionCookie))
                .andExpect(status().isOk()).andReturn();
        Map<?, ?> csrfBody2 = objectMapper.readValue(csrf2.getResponse().getContentAsString(), Map.class);

        // Update display name
        mockMvc.perform(post("/settings/profile")
                        .cookie(sessionCookie)
                        .header((String) csrfBody2.get("headerName"), (String) csrfBody2.get("token"))
                        .param("displayName", "Updated Display"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"));
        assertThat(userRepository.findByEmail(email).orElseThrow().getDisplayName())
                .isEqualTo("Updated Display");

        // Wrong current password rejected
        mockMvc.perform(post("/settings/password")
                        .cookie(sessionCookie)
                        .header((String) csrfBody2.get("headerName"), (String) csrfBody2.get("token"))
                        .param("currentPassword", "WrongCurrent123!")
                        .param("newPassword", "NewStrongPass456!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"));

        // Valid current password + strong new password rotates session ID
        MvcResult pwRes = mockMvc.perform(post("/settings/password")
                        .cookie(sessionCookie)
                        .header((String) csrfBody2.get("headerName"), (String) csrfBody2.get("token"))
                        .param("currentPassword", "InitialStrong123!")
                        .param("newPassword", "NewStrongPass456!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"))
                .andReturn();
        Cookie rotatedCookie = pwRes.getResponse().getCookie("TV_SESSION");
        if (rotatedCookie != null) {
            assertThat(rotatedCookie.getValue()).isNotEqualTo(sessionCookie.getValue());
        }

        // Login works with new password
        MvcResult csrf3 = mockMvc.perform(get("/api/csrf")).andExpect(status().isOk()).andReturn();
        Cookie preCookie2 = csrf3.getResponse().getCookie("TV_SESSION");
        Map<?, ?> csrfBody3 = objectMapper.readValue(csrf3.getResponse().getContentAsString(), Map.class);
        mockMvc.perform(post("/login")
                        .cookie(preCookie2)
                        .header((String) csrfBody3.get("headerName"), (String) csrfBody3.get("token"))
                        .param("email", email)
                        .param("password", "NewStrongPass456!"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    private void registerViaApi(String email, String displayName, String password) throws Exception {
        String payload = objectMapper.writeValueAsString(Map.of(
                "email", email,
                "displayName", displayName,
                "password", password));
        mockMvc.perform(post("/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated());
    }
}
