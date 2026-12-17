package com.vivek.ztiam.lifecycle;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.UserView;
import com.vivek.ztiam.user.UserRepository;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The scripted joiner → mover → leaver scenario: one committed event per request step, replayable,
 * audited, and gated to ADMIN by policy.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class DemoScenarioTest {

    private static final String ADMIN_PASSWORD = "admin123";

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-demo;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private UserRepository users;

    @Autowired
    private DemoScenarioService scenario;

    @BeforeEach
    void cleanDemoAccounts() {
        scenario.resetDemoAccounts();
    }

    @Test
    void scenarioRunsJoinerMoverLeaverInOrderAndAuditsEachStep() throws Exception {
        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.timeline.length()").value(4))
                .andExpect(jsonPath("$.timeline[0].type").value("HIRE"))
                .andExpect(jsonPath("$.timeline[0].outcome").value("HIRED"))
                .andExpect(jsonPath("$.timeline[2].type").value("MOVE"))
                .andExpect(jsonPath("$.timeline[2].outcome").value("MOVED"))
                .andExpect(jsonPath("$.timeline[3].type").value("TERMINATION"))
                .andExpect(jsonPath("$.timeline[3].outcome").value("TERMINATED"))
                .andExpect(jsonPath("$.hired").value(2))
                .andExpect(jsonPath("$.moved").value(1))
                .andExpect(jsonPath("$.terminated").value(1))
                .andExpect(jsonPath("$.skipped").value(0));

        UserView priya = directory.getUser(users.findByUsername("priya.sharma").orElseThrow().getId());
        assertThat(priya.department()).isEqualTo("Platform");
        assertThat(priya.enabled()).isTrue();
        assertThat(priya.roles()).extracting(UserView.RoleView::name)
                .containsExactlyInAnyOrder("PLATFORM", "USER");

        UserView arjun = directory.getUser(users.findByUsername("arjun.rao").orElseThrow().getId());
        assertThat(arjun.enabled()).isFalse();
        assertThat(arjun.roles()).isEmpty();

        mockMvc.perform(get("/api/audit").param("action", "HR_MOVE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].actor").value("hris"))
                .andExpect(jsonPath("$.content[0].targetId").value("priya.sharma"));
        mockMvc.perform(get("/api/audit").param("action", "HR_TERMINATION")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(jsonPath("$.content[*].targetId", hasItem("arjun.rao")))
                .andExpect(jsonPath("$.content[0].outcome").value("SUCCESS"));
        mockMvc.perform(get("/api/audit/verify").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void scenarioIsReplayableWithoutDuplicatingAccounts() throws Exception {
        runDemo();
        long afterFirstRun = users.count();

        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.timeline.length()").value(4))
                .andExpect(jsonPath("$.skipped").value(0))
                .andExpect(jsonPath("$.hired").value(2));

        assertThat(users.count()).isEqualTo(afterFirstRun);
        assertThat(users.findByUsername("arjun.rao").orElseThrow().isEnabled()).isFalse();
    }

    @Test
    void scenarioDoesNotDeleteANonDemoAccountWithTheSameEmployeeNumber() throws Exception {
        UserView real = directory.createUser(new CreateUserRequest("real.person", "real.person@example.com",
                "Real Person", "E1001", "Engineering", "Str0ngPassword123!", List.of("USER")));
        try {
            mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                            .with(httpBasic("admin", ADMIN_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.skipped").value(2))
                    .andExpect(jsonPath("$.moved").value(0));

            UserView untouched = directory.getUser(real.id());
            assertThat(untouched.department()).as("the collision account must stay untouched")
                    .isEqualTo("Engineering");
            assertThat(untouched.enabled()).isTrue();
            mockMvc.perform(get("/api/admin/users").param("q", "real.person")
                            .with(httpBasic("admin", ADMIN_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.content[0].username").value("real.person"));
        } finally {
            directory.deleteUser(real.id());
        }
    }

    @Test
    void scenarioRequiresAdminPolicy() throws Exception {
        directory.createUser(new CreateUserRequest("demo.member", "demo.member@example.com",
                "Demo Member", null, null, "Str0ngPassword123!", null));

        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                        .with(httpBasic("demo.member", "Str0ngPassword123!")))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0"))
                .andExpect(status().isUnauthorized());
    }

    private void runDemo() throws Exception {
        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk());
    }
}
