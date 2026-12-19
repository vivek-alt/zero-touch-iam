package com.vivek.ztiam.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.vivek.ztiam.directory.CreateRoleRequest;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import java.util.List;
import org.casbin.jcasbin.main.Enforcer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Policy enforcement over real requests: deny by default, role grants from the CSV, and the fact
 * that a runtime policy change is honoured on the next request.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PolicyApiTest {

    private static final String PASSWORD = "Str0ngPassword123!";
    private static final String ADMIN_PASSWORD = "admin123";

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-policy;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private Enforcer enforcer;

    @Test
    void adminEndpointsAreGovernedByPolicy() throws Exception {
        createUser("policy.member", "policy.member@example.com", null);

        mockMvc.perform(get("/api/admin/users").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/users").with(httpBasic("policy.member", PASSWORD)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/users"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void selfServiceWorksForAnyRoleBecauseOfTheAuthenticatedSubject() throws Exception {
        // A role outside the CSV's subjects: access to /api/me must not depend on it.
        directory.createRole(new CreateRoleRequest("CONTRACTOR", "External contractor"));
        createUser("policy.contractor", "policy.contractor@example.com", List.of("CONTRACTOR"));

        mockMvc.perform(get("/api/me").with(httpBasic("policy.contractor", PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("policy.contractor"));
        mockMvc.perform(get("/api/admin/roles").with(httpBasic("policy.contractor", PASSWORD)))
                .andExpect(status().isForbidden());
    }

    @Test
    void aNewPolicyRuleTakesEffectOnTheNextRequest() throws Exception {
        directory.createRole(new CreateRoleRequest("AUDITOR", "Read-only auditor"));
        createUser("policy.auditor", "policy.auditor@example.com", List.of("AUDITOR"));

        mockMvc.perform(get("/api/audit").with(httpBasic("policy.auditor", PASSWORD)))
                .andExpect(status().isForbidden());

        enforcer.addPolicy("AUDITOR", "^/api/audit(/.*)?$", "GET");
        try {
            mockMvc.perform(get("/api/audit").with(httpBasic("policy.auditor", PASSWORD)))
                    .andExpect(status().isOk());
            // The grant is method-scoped.
            mockMvc.perform(get("/api/admin/users").with(httpBasic("policy.auditor", PASSWORD)))
                    .andExpect(status().isForbidden());
        } finally {
            enforcer.removePolicy("AUDITOR", "^/api/audit(/.*)?$", "GET");
        }

        mockMvc.perform(get("/api/audit").with(httpBasic("policy.auditor", PASSWORD)))
                .andExpect(status().isForbidden());
    }

    @Test
    void operatorsCanInspectTheLoadedPolicy() throws Exception {
        mockMvc.perform(get("/api/admin/policies").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.model", containsString("[matchers]")))
                .andExpect(jsonPath("$.policies[*].subject", hasItem("ADMIN")))
                .andExpect(jsonPath("$.policies[?(@.subject == 'AUTHENTICATED')].path", hasItem("^/api/me(/.*)?$")));
    }

    private void createUser(String username, String email, List<String> roles) {
        directory.createUser(new CreateUserRequest(username, email, "Policy Test", null, null, PASSWORD, roles));
    }
}
