package com.vivek.ztiam.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.vivek.ztiam.audit.AuditService.AuditEventView;
import com.vivek.ztiam.audit.AuditService.ChainVerification;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
/**
 * The audit trail is append-only and hash-chained: altering history must be detectable.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuditChainTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuditService audit;

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    @Transactional
    void appendedEventsFormAValidChain() {
        long start = audit.count();

        audit.append("TEST_ACTION", "user", "alice", "SUCCESS", Map.of("k", "v"));
        audit.append("TEST_ACTION", "user", "bob", "SUCCESS", Map.of("k", "v"));
        audit.append("TEST_ACTION", "user", "carol", "SUCCESS", Map.of("k", "v"));

        ChainVerification verification = audit.verify();
        assertThat(audit.count()).isEqualTo(start + 3);
        assertThat(verification.valid()).isTrue();
        assertThat(verification.eventsChecked()).isEqualTo(start + 3);
        assertThat(verification.brokenAtSequence()).isNull();
    }

    @Test
    @Transactional
    void tamperingWithAnEventBreaksTheChainAtThatSequence() {
        AuditEventView middle = audit.append("TEST_ACTION", "user", "mallory", "SUCCESS", Map.of("k", "v"));

        // Simulate an attacker editing history directly in the database.
        jdbc.update("UPDATE audit_events SET details = ? WHERE seq = ?", "{\"k\":\"forged\"}", middle.seq());

        ChainVerification verification = audit.verify();
        assertThat(verification.valid()).isFalse();
        assertThat(verification.brokenAtSequence()).isEqualTo(middle.seq());
    }

    @Test
    void auditApiIsAdminOnlyAndReportsChainIntegrity() throws Exception {
        mockMvc.perform(get("/api/audit/verify").with(httpBasic("admin", "admin123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        mockMvc.perform(get("/api/audit").with(httpBasic("admin", "admin123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].hash").isNotEmpty())
                .andExpect(jsonPath("$.content[0].prevHash").isNotEmpty())
                .andExpect(jsonPath("$.content[0].seq").isNumber());
    }

    @Test
    void auditIsNotReadableByAnonymousCallers() throws Exception {
        mockMvc.perform(get("/api/audit")).andExpect(status().isUnauthorized());
    }
}
