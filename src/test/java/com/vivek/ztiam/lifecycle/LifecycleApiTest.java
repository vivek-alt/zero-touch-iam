package com.vivek.ztiam.lifecycle;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItems;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.security.CustomUserDetailsService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

/**
 * The zero-touch loop: a mock HRIS drives hire → move → termination with no manual admin work,
 * and every step lands in the tamper-evident audit trail.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class LifecycleApiTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuditService audit;

    @Autowired
    private CustomUserDetailsService userDetailsService;

    @Test
    void syncAppliesHiresMovesAndTerminationsFromTheHrSource() throws Exception {
        sync()
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hired").value(2))
                .andExpect(jsonPath("$.moved").value(1))
                .andExpect(jsonPath("$.terminated").value(1))
                .andExpect(jsonPath("$.skipped").value(0))
                .andExpect(jsonPath("$.events").value(4));

        // Hired in Engineering, then moved to Platform: entitlements are recomputed, not accreted.
        mockMvc.perform(get("/api/admin/users")
                        .param("q", "priya.sharma")
                        .with(httpBasic("admin", "admin123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].department").value("Platform"))
                .andExpect(jsonPath("$.content[0].employeeNumber").value("E1001"))
                .andExpect(jsonPath("$.content[0].enabled").value(true))
                .andExpect(jsonPath("$.content[0].roles[*].name", containsInAnyOrder("USER", "PLATFORM")));

        // Terminated: access revoked immediately, entitlements removed.
        mockMvc.perform(get("/api/admin/users")
                        .param("q", "arjun.rao")
                        .with(httpBasic("admin", "admin123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].enabled").value(false))
                .andExpect(jsonPath("$.content[0].roles").isEmpty());

        mockMvc.perform(get("/api/audit").with(httpBasic("admin", "admin123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].action", hasItems("HR_HIRE", "HR_MOVE", "HR_TERMINATION")))
                .andExpect(jsonPath("$.content[?(@.action == 'HR_HIRE')].actor", hasItems("hris")));
        assertThat(audit.verify().valid()).isTrue();
    }

    @Test
    void runningTheSameHrFeedTwiceChangesNothing() throws Exception {
        sync().andExpect(jsonPath("$.hired").value(2));

        sync()
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hired").value(0))
                .andExpect(jsonPath("$.moved").value(0))
                .andExpect(jsonPath("$.terminated").value(0))
                .andExpect(jsonPath("$.skipped").value(4));

        mockMvc.perform(get("/api/admin/users")
                        .param("q", "priya.sharma")
                        .with(httpBasic("admin", "admin123")))
                .andExpect(jsonPath("$.content.length()").value(1));
    }

    @Test
    void terminatedEmployeeIsDisabledForAuthentication() throws Exception {
        sync().andExpect(status().isOk());

        var arjun = userDetailsService.loadUserByUsername("arjun.rao");
        assertThat(arjun.isEnabled()).isFalse();
        assertThat(arjun.getAuthorities()).isEmpty();
    }

    private org.springframework.test.web.servlet.ResultActions sync() throws Exception {
        return mockMvc.perform(post("/api/admin/lifecycle/sync").with(httpBasic("admin", "admin123")));
    }
}
