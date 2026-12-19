package com.vivek.ztiam.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Self-service portal: shell routing/assets, profile edits, password change, MFA endpoints reuse,
 * current session summary, and activity scoped to the signed-in account.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PortalApiTest {

    private static final String ADMIN_PASSWORD = "admin123";
    private static final String PASSWORD = "Str0ngPassword123!";
    private static final String NEW_PASSWORD = "N3wPassw0rd!234";

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-portal;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Test
    void portalRequiresLoginAndIsWhereRootLands() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/portal"));
        for (String path : new String[]{"/portal", "/portal/", "/portal/app.js", "/portal/styles.css"}) {
            mockMvc.perform(get(path))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));
        }
    }

    @Test
    void signedInUserGetsThePortalShellAndAssets() throws Exception {
        createUser("portal.shell", "portal.shell@example.com");
        MockHttpSession session = login("portal.shell", PASSWORD);

        mockMvc.perform(get("/portal").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Zero-Touch IAM")))
                .andExpect(content().string(containsString("My account")))
                .andExpect(content().string(containsString("/portal/app.js")));
        mockMvc.perform(get("/portal/app.js").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("loadProfile")));
        mockMvc.perform(get("/portal/styles.css").session(session))
                .andExpect(status().isOk());
    }

    @Test
    void profileIsReadableAndEditableOnlyForTheSignedInAccount() throws Exception {
        createUser("portal.alice", "portal.alice@example.com");
        createUser("portal.bob", "portal.bob@example.com");

        mockMvc.perform(get("/api/me/profile")).andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/me/profile").with(httpBasic("portal.alice", PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("portal.alice"))
                .andExpect(jsonPath("$.email").value("portal.alice@example.com"))
                .andExpect(jsonPath("$.roles[0].name").value("USER"));

        // Roles/employee number/enabled are directory-managed: extra body fields are ignored.
        mockMvc.perform(patch("/api/me/profile").with(httpBasic("portal.alice", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"displayName":"Alice Example","email":"Alice.New@Example.com",
                                 "employeeNumber":"E999","roles":["ADMIN"],"enabled":false}"""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName").value("Alice Example"))
                .andExpect(jsonPath("$.email").value("alice.new@example.com"))
                .andExpect(jsonPath("$.employeeNumber").doesNotExist())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles.length()").value(1))
                .andExpect(jsonPath("$.roles[0].name").value("USER"));

        mockMvc.perform(patch("/api/me/profile").with(httpBasic("portal.alice", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"portal.bob@example.com\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.title").value("Email already exists"));
        mockMvc.perform(patch("/api/me/profile").with(httpBasic("portal.alice", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"not-an-email\"}"))
                .andExpect(status().isBadRequest());

        // Blank display name clears it.
        mockMvc.perform(patch("/api/me/profile").with(httpBasic("portal.alice", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName").doesNotExist());

        mockMvc.perform(get("/api/audit").param("action", "PROFILE_UPDATE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].actor").value("portal.alice"))
                .andExpect(jsonPath("$.content[0].targetType").value("user"))
                .andExpect(jsonPath("$.content[0].targetId").value("portal.alice"))
                .andExpect(jsonPath("$.content[0].details", containsString("displayName")))
                .andExpect(jsonPath("$.content[1].details", containsString("email")))
                .andExpect(jsonPath("$.content[1].details", containsString("displayName")));
    }

    @Test
    void passwordChangeRequiresCurrentPasswordAndTakesEffect() throws Exception {
        createUser("portal.carol", "portal.carol@example.com");

        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.carol", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"wrong-password-1\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Invalid current password"));
        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.carol", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + PASSWORD + "\",\"newPassword\":\"" + PASSWORD + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Password unchanged"));
        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.carol", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + PASSWORD + "\",\"newPassword\":\"short\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.carol", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + PASSWORD + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/me").with(httpBasic("portal.carol", PASSWORD)))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/me").with(httpBasic("portal.carol", NEW_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("portal.carol"));

        mockMvc.perform(get("/api/audit").param("action", "PASSWORD_CHANGE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].actor").value("portal.carol"))
                .andExpect(jsonPath("$.content[0].targetId").value("portal.carol"));
    }

    @Test
    void activityShowsOnlyEventsInvolvingTheCaller() throws Exception {
        createUser("portal.dave", "portal.dave@example.com");
        createUser("portal.erin", "portal.erin@example.com");

        mockMvc.perform(patch("/api/me/profile").with(httpBasic("portal.dave", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"Dave\"}"))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.dave", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + PASSWORD + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isNoContent());
        mockMvc.perform(post("/api/me/password").with(httpBasic("portal.erin", PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"" + PASSWORD + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/me/activity")).andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/me/activity").param("limit", "50")
                        .with(httpBasic("portal.dave", NEW_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].action").value("PASSWORD_CHANGE"))
                .andExpect(jsonPath("$[*].action", hasItem("PROFILE_UPDATE")))
                .andExpect(jsonPath("$[*].action", hasItem("USER_CREATE")))
                .andExpect(jsonPath("$[*].actor", hasItem("portal.dave")))
                .andExpect(jsonPath("$[*].actor", not(hasItem("portal.erin"))))
                .andExpect(jsonPath("$[*].targetId", not(hasItem("portal.erin"))));

        mockMvc.perform(get("/api/me/activity").param("limit", "1")
                        .with(httpBasic("portal.dave", NEW_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].action").value("PASSWORD_CHANGE"));
    }

    @Test
    void sessionEndpointDescribesTheCurrentBrowserSession() throws Exception {
        createUser("portal.frank", "portal.frank@example.com");
        MockHttpSession session = login("portal.frank", PASSWORD);

        mockMvc.perform(get("/api/me/session").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("portal.frank"))
                .andExpect(jsonPath("$.sessionId").value(org.hamcrest.Matchers.hasLength(12)))
                .andExpect(jsonPath("$.createdAt").isNotEmpty())
                .andExpect(jsonPath("$.lastAccessedAt").isNotEmpty())
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_USER")));

        mockMvc.perform(get("/api/me/session").with(httpBasic("portal.frank", PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("portal.frank"))
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_USER")));
    }

    @Test
    void loginPageRendersEveryStateIncludingQueryDrivenNotices() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("action=\"/login\"")))
                .andExpect(content().string(containsString("name=\"_csrf\"")))
                .andExpect(content().string(containsString("Zero-Touch")));
        mockMvc.perform(get("/login?logout"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("You have been signed out.")));
        mockMvc.perform(get("/login?error"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Incorrect username or password.")));
        mockMvc.perform(get("/login?mfa=locked"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Too many invalid authentication codes")));
        mockMvc.perform(get("/login?foo=bar"))
                .andExpect(status().isOk());

        // A bad password lands on the error state that now actually renders.
        mockMvc.perform(formLogin().user("portal.shell").password("definitely-wrong"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void selfServiceCannotReachAdminEndpoints() throws Exception {
        createUser("portal.mallory", "portal.mallory@example.com");
        mockMvc.perform(get("/api/admin/users").with(httpBasic("portal.mallory", PASSWORD)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/audit").with(httpBasic("portal.mallory", PASSWORD)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/webhooks").with(httpBasic("portal.mallory", PASSWORD)))
                .andExpect(status().isForbidden());
        assertThat(directory.getUserByUsername("portal.mallory").roles())
                .extracting(com.vivek.ztiam.directory.UserView.RoleView::name)
                .containsExactly("USER");
    }

    private void createUser(String username, String email) {
        directory.createUser(new CreateUserRequest(username, email, "Portal Test", null, null, PASSWORD, null));
    }

    private MockHttpSession login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(formLogin().user(username).password(password))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }
}
