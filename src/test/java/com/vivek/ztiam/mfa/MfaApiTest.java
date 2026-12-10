package com.vivek.ztiam.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.user.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * TOTP second factor end to end: enrolment, the gated browser login, replay refusal, the Basic-auth
 * bypass guard, admin reset and the attempt limit. Time is fixed so drift and replay are exact.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(MfaApiTest.TestClockConfig.class)
class MfaApiTest {

    private static final String PASSWORD = "Str0ngPassword123!";
    private static final String ADMIN_PASSWORD = "admin123";
    private static final MutableClock CLOCK =
            new MutableClock(Instant.parse("2026-01-05T09:00:00Z"));

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-mfa;DB_CLOSE_DELAY=-1");
        registry.add("zt-iam.mfa.encryption-key", () -> "bXktMzItYnl0ZS10ZXN0LWtleS0wMDAwMDAwMDAwMDA=");
    }

    @TestConfiguration
    static class TestClockConfig {
        @Bean
        @Primary
        Clock testClock() {
            return CLOCK;
        }
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private UserRepository users;

    @BeforeEach
    void resetClock() {
        CLOCK.set(Instant.parse("2026-01-05T09:00:00Z"));
    }

    // ------------------------------------------------------------------ tests

    @Test
    void unconfirmedEnrolmentDoesNotGateLogin() throws Exception {
        createUser("mfa.pending", "mfa.pending@example.com");
        MockHttpSession session = login("mfa.pending");
        assertThat(session).isNotNull();

        MvcResult enrol = mockMvc.perform(post("/api/me/mfa/totp").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secret", org.hamcrest.Matchers.notNullValue()))
                .andExpect(jsonPath("$.otpauthUri", containsString("otpauth://totp/Zero-Touch%20IAM:")))
                .andReturn();
        String secret = JsonPath.read(enrol.getResponse().getContentAsString(), "$.secret");

        mockMvc.perform(get("/api/me/mfa").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totp.enrolled").value(true))
                .andExpect(jsonPath("$.totp.confirmed").value(false));

        // A half-finished enrolment must not lock the user out.
        assertThat(login("mfa.pending")).isNotNull();
        mockMvc.perform(get("/api/me").session(login("mfa.pending")))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/me/mfa/totp/confirm").session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code(secret, 0) + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totp.confirmed").value(true));
    }

    @Test
    void confirmedEnrolmentGatesLoginUntilAValidCodeIsGiven() throws Exception {
        String secret = enrol("mfa.gated", "mfa.gated@example.com").secret();

        MvcResult loginResult = loginRequest("mfa.gated");
        mockMvc.perform(get("/login/mfa").session(sessionOf(loginResult)))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Two-factor authentication")));
        assertThat(loginResult.getResponse().getRedirectedUrl()).isEqualTo("/login/mfa");

        MockHttpSession gated = sessionOf(loginResult);
        mockMvc.perform(get("/api/me").session(gated))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/login/mfa").param("code", "000000").session(gated).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login/mfa?error"));
        mockMvc.perform(get("/api/me").session(gated))
                .andExpect(status().isUnauthorized());

        CLOCK.advance(Duration.ofSeconds(30));
        mockMvc.perform(post("/login/mfa").param("code", code(secret, 0)).session(gated).with(csrf()))
                .andExpect(status().is3xxRedirection())
                // The earlier unauthorised GET was saved, so the completed login returns there.
                .andExpect(redirectedUrlPattern("**/api/me*"));

        mockMvc.perform(get("/api/me").session(gated))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorities", hasItem("FACTOR_PASSWORD")))
                .andExpect(jsonPath("$.authorities", hasItem("FACTOR_TOTP")))
                .andExpect(jsonPath("$.authorities.length()").value(3));

        mockMvc.perform(get("/api/audit").param("action", "MFA_TOTP_VERIFIED")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("mfa.gated")));
    }

    @Test
    void acceptedCodeCannotBeReplayed() throws Exception {
        String secret = enrol("mfa.replay", "mfa.replay@example.com").secret();

        CLOCK.advance(Duration.ofSeconds(30));
        String firstCode = code(secret, 0);
        completeLogin("mfa.replay", firstCode);

        // A second login with the same code must fail: its time step was already consumed.
        MvcResult second = loginRequest("mfa.replay");
        mockMvc.perform(post("/login/mfa").param("code", firstCode)
                        .session(sessionOf(second)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login/mfa?error"));

        CLOCK.advance(Duration.ofSeconds(30));
        mockMvc.perform(post("/login/mfa").param("code", code(secret, 0))
                        .session(sessionOf(second)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));

        mockMvc.perform(get("/api/audit").param("action", "MFA_TOTP_FAILED")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("mfa.replay")));
    }

    @Test
    void basicAuthCannotBypassAnEnrolledFactor() throws Exception {
        enrol("mfa.basic", "mfa.basic@example.com");

        mockMvc.perform(get("/api/me").with(httpBasic("mfa.basic", PASSWORD)))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("Second factor required")));
    }

    @Test
    void removingTheFactorRequiresACurrentCode() throws Exception {
        Enrolment enrolment = enrol("mfa.remove", "mfa.remove@example.com");
        String secret = enrolment.secret();
        MockHttpSession session = enrolment.session();

        mockMvc.perform(delete("/api/me/mfa/totp").session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"000000\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(delete("/api/me/mfa/totp").session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code(secret, 0) + "\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/me/mfa").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totp.enrolled").value(false));
        assertThat(loginRequest("mfa.remove").getResponse().getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void adminResetClearsTheFactorAndIsAudited() throws Exception {
        enrol("mfa.reset", "mfa.reset@example.com");
        assertThat(loginRequest("mfa.reset").getResponse().getRedirectedUrl()).isEqualTo("/login/mfa");

        String userId = users.findByUsername("mfa.reset").orElseThrow().getId().toString();
        mockMvc.perform(post("/api/admin/users/{id}/mfa/reset", userId)
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNoContent());

        assertThat(loginRequest("mfa.reset").getResponse().getRedirectedUrl()).isEqualTo("/");

        mockMvc.perform(get("/api/audit").param("action", "MFA_RESET")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("mfa.reset")));
    }

    @Test
    void failedAttemptsDiscardThePendingLogin() throws Exception {
        enrol("mfa.locked", "mfa.locked@example.com");

        MvcResult result = loginRequest("mfa.locked");
        MockHttpSession session = sessionOf(result);
        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(post("/login/mfa").param("code", "000000").session(session).with(csrf()))
                    .andExpect(status().is3xxRedirection());
        }
        mockMvc.perform(post("/login/mfa").param("code", "000000").session(session).with(csrf()))
                .andExpect(redirectedUrl("/login"));

        mockMvc.perform(get("/api/me").session(session))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void secondFactorPageRequiresAPendingPasswordStep() throws Exception {
        mockMvc.perform(get("/login/mfa"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void enrolmentIsAudited() throws Exception {
        enrol("mfa.audit", "mfa.audit@example.com");
        mockMvc.perform(get("/api/audit").param("action", "MFA_TOTP_ENROLLED")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("mfa.audit")));
    }

    // ---------------------------------------------------------------- helpers

    private void createUser(String username, String email) {
        directory.createUser(new CreateUserRequest(username, email, "Test User", null, null, PASSWORD, null));
    }

    private record Enrolment(String secret, MockHttpSession session) {
    }

    /** Enrols and confirms a factor, returning its secret and the authenticated session. */
    private Enrolment enrol(String username, String email) throws Exception {
        createUser(username, email);
        MockHttpSession session = login(username);
        MvcResult result = mockMvc.perform(post("/api/me/mfa/totp").session(session))
                .andExpect(status().isOk())
                .andReturn();
        String secret = JsonPath.read(result.getResponse().getContentAsString(), "$.secret");
        mockMvc.perform(post("/api/me/mfa/totp/confirm").session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code(secret, 0) + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totp.confirmed").value(true));
        return new Enrolment(secret, session);
    }

    private MvcResult loginRequest(String username) throws Exception {
        return mockMvc.perform(formLogin().user(username).password(PASSWORD))
                .andExpect(status().is3xxRedirection())
                .andReturn();
    }

    private static MockHttpSession sessionOf(MvcResult result) {
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private MockHttpSession login(String username) throws Exception {
        return sessionOf(loginRequest(username));
    }

    private void completeLogin(String username, String code) throws Exception {
        MvcResult result = loginRequest(username);
        mockMvc.perform(post("/login/mfa").param("code", code)
                        .session(sessionOf(result)).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    private static String code(String secret, int stepOffset) {
        long step = Totp.step(CLOCK.instant(), 30) + stepOffset;
        return Totp.code(secret, step, 6);
    }

    static final class MutableClock extends Clock {

        private Instant instant;

        MutableClock(Instant instant) {
            this.instant = instant;
        }

        void set(Instant instant) {
            this.instant = instant;
        }

        void advance(Duration duration) {
            this.instant = this.instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}
