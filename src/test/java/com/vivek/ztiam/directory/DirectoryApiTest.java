package com.vivek.ztiam.directory;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;

/**
 * Admin directory API: users, roles, groups. Every mutation must be audited.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class DirectoryApiTest {

    private static final String ADMIN = "admin";
    private static final String ADMIN_PASSWORD = "admin123";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void adminCanListUsers() throws Exception {
        mockMvc.perform(get("/api/admin/users").with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].username", hasItem(ADMIN)))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(20))
                .andExpect(jsonPath("$.totalElements").value(org.hamcrest.Matchers.greaterThan(0)));
    }

    @Test
    void createUserReturnsCreatedAndRecordsAudit() throws Exception {
        createUser("jane", "USER")
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", notNullValue()))
                .andExpect(jsonPath("$.id", notNullValue()))
                .andExpect(jsonPath("$.username").value("jane"))
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles[*].name", containsInAnyOrder("USER")));

        mockMvc.perform(get("/api/audit").with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].action", hasItem("USER_CREATE")))
                .andExpect(jsonPath("$.content[?(@.action == 'USER_CREATE')].targetId", hasItem("jane")));
    }

    @Test
    void userWithoutAdminRoleIsForbiddenFromAdminApi() throws Exception {
        createUser("viewer", "USER").andExpect(status().isCreated());

        mockMvc.perform(get("/api/admin/users").with(httpBasic("viewer", "Password123!")))
                .andExpect(status().isForbidden());
    }

    @Test
    void assignedRoleAppearsAsAuthorityOnMe() throws Exception {
        String id = createUserAndGetId("operator", "USER");
        mockMvc.perform(put("/api/admin/users/{id}/roles", id)
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"ADMIN\",\"USER\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[*].name", containsInAnyOrder("ADMIN", "USER")));

        mockMvc.perform(get("/api/me").with(httpBasic("operator", "Password123!")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorities", hasItems("ROLE_ADMIN", "ROLE_USER")));
    }

    @Test
    void disablingUserBlocksAuthenticationAndIsAudited() throws Exception {
        String id = createUserAndGetId("terminated", "USER");

        mockMvc.perform(patch("/api/admin/users/{id}", id)
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        mockMvc.perform(get("/api/me").with(httpBasic("terminated", "Password123!")))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/audit").with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].action", hasItem("USER_DISABLE")));
    }

    @Test
    void duplicateUsernameReturnsConflictProblem() throws Exception {
        createUser("dupe", "USER").andExpect(status().isCreated());

        createUser("dupe", "USER")
                .andExpect(status().isConflict())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.title").value("Username already exists"));
    }

    @Test
    void invalidPayloadReturnsValidationProblem() throws Exception {
        mockMvc.perform(post("/api/admin/users")
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"\",\"email\":\"not-an-email\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errors[*].field", containsInAnyOrder("username", "email", "password")));
    }

    @Test
    void groupMembershipIsTracked() throws Exception {
        String userId = createUserAndGetId("grouped", "USER");

        String groupId = readId(mockMvc.perform(post("/api/admin/groups")
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"engineering\",\"description\":\"Engineering\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.memberCount").value(0)));

        mockMvc.perform(put("/api/admin/groups/{groupId}/members/{userId}", groupId, userId)
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.memberCount").value(1))
                .andExpect(jsonPath("$.members[*].username", containsInAnyOrder("grouped")));

        mockMvc.perform(delete("/api/admin/groups/{groupId}/members/{userId}", groupId, userId)
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.memberCount").value(0));

        mockMvc.perform(get("/api/audit").with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].action", hasItem("GROUP_MEMBER_ADD")))
                .andExpect(jsonPath("$.content[*].action", hasItem("GROUP_MEMBER_REMOVE")));
    }

    @Test
    void createRoleIsAvailableForAssignment() throws Exception {
        mockMvc.perform(post("/api/admin/roles")
                        .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"AUDITOR\",\"description\":\"Read-only auditor\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("AUDITOR"))
                .andExpect(jsonPath("$.system").value(false));

        mockMvc.perform(get("/api/admin/roles").with(httpBasic(ADMIN, ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].name", hasItem("AUDITOR")))
                .andExpect(jsonPath("$[*].name", hasItem("ADMIN")));
    }

    private ResultActions createUser(String username, String role) throws Exception {
        return mockMvc.perform(post("/api/admin/users")
                .with(httpBasic(ADMIN, ADMIN_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"username":"%s","email":"%s@example.com","displayName":"%s",\
                        "password":"Password123!","roles":["%s"]}""".formatted(username, username, username, role)));
    }

    private String createUserAndGetId(String username, String role) throws Exception {
        return readId(createUser(username, role).andExpect(status().isCreated()));
    }

    private static String readId(ResultActions actions) throws Exception {
        String body = actions.andReturn().getResponse().getContentAsString();
        int start = body.indexOf("\"id\":\"") + 6;
        return body.substring(start, body.indexOf('"', start));
    }
}
