package com.vivek.ztiam.webhook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Webhook subscription API: creation (secret shown once), validation, delivery log, policy and
 * audit.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class WebhookApiTest {

    private static final String ADMIN_PASSWORD = "admin123";
    private static final String MEMBER_PASSWORD = "Str0ngPassword123!";

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-webhook-api;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private WebhookDeliveryRepository deliveries;

    @Autowired
    private WebhookSubscriptionRepository subscriptions;

    @BeforeEach
    void cleanSubscriptions() {
        deliveries.deleteAll();
        subscriptions.deleteAll();
    }

    @Test
    void createReturnsTheSecretOnceAndNeverListsItAgain() throws Exception {
        MvcResult created = mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"url":"https://siem.example.com/hooks/ztiam",
                                 "description":"SIEM ingest",
                                 "events":"user.hired, user.terminated"}"""))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", startsWith("/api/admin/webhooks/")))
                .andExpect(jsonPath("$.secret").value(startsWith("whsec_")))
                .andExpect(jsonPath("$.subscription.url").value("https://siem.example.com/hooks/ztiam"))
                .andExpect(jsonPath("$.subscription.description").value("SIEM ingest"))
                .andExpect(jsonPath("$.subscription.events").value("user.hired,user.terminated"))
                .andExpect(jsonPath("$.subscription.active").value(true))
                .andReturn();
        String id = JsonPath.read(created.getResponse().getContentAsString(), "$.subscription.id");

        // Only the encrypted form is stored.
        WebhookSubscription stored = subscriptions.findById(UUID.fromString(id)).orElseThrow();
        assertThat(stored.getSecretCiphertext()).doesNotContain("whsec_");

        mockMvc.perform(get("/api/admin/webhooks").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(id))
                .andExpect(jsonPath("$[0].url").value("https://siem.example.com/hooks/ztiam"))
                .andExpect(jsonPath("$[0].secret").doesNotExist())
                .andExpect(jsonPath("$[0].secretCiphertext").doesNotExist());

        mockMvc.perform(delete("/api/admin/webhooks/" + id).with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/api/admin/webhooks").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
        mockMvc.perform(delete("/api/admin/webhooks/" + id).with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNotFound());
    }

    @Test
    void createValidatesUrlAndEvents() throws Exception {
        for (String badUrl : List.of("ftp://example.com/hook", "http://user:secret@example.com/hook",
                "/relative/path", "not a url")) {
            mockMvc.perform(post("/api/admin/webhooks")
                            .with(httpBasic("admin", ADMIN_PASSWORD))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"url\":\"" + badUrl + "\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.title").value("Invalid webhook URL"));
        }
        mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com/hook\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.subscription.events").value("*"));
        mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com/hook\",\"events\":\"user.fired\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Unsupported webhook event"))
                .andExpect(jsonPath("$.detail").value(containsString("user.hired")));
        mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com/hook\",\"events\":\"*\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.subscription.events").value("*"));
    }

    @Test
    void testDeliveryIsQueuedListedAndCannotBeRetriedWhilePending() throws Exception {
        String id = create("https://example.com/hook", null);

        MvcResult tested = mockMvc.perform(post("/api/admin/webhooks/" + id + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.eventType").value("webhook.test"))
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andReturn();
        String deliveryId = JsonPath.read(tested.getResponse().getContentAsString(), "$.id");

        mockMvc.perform(get("/api/admin/webhooks/" + id + "/deliveries")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].id").value(deliveryId))
                .andExpect(jsonPath("$[0].subscriptionId").value(id));

        mockMvc.perform(post("/api/admin/webhooks/" + id + "/deliveries/" + deliveryId + "/retry")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.title").value("Delivery already pending"));

        mockMvc.perform(post("/api/admin/webhooks/" + UUID.randomUUID() + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNotFound());
    }

    @Test
    void deletingASubscriptionRemovesItsDeliveries() throws Exception {
        String id = create("https://example.com/hook", null);
        mockMvc.perform(post("/api/admin/webhooks/" + id + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted());
        assertThat(deliveries.count()).isEqualTo(1);

        mockMvc.perform(delete("/api/admin/webhooks/" + id).with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNoContent());
        assertThat(deliveries.count()).isZero();
    }

    @Test
    void subscriptionApiIsAdminOnly() throws Exception {
        directory.createUser(new CreateUserRequest("webhook.member", "webhook.member@example.com",
                "Webhook Member", null, null, MEMBER_PASSWORD, null));

        mockMvc.perform(get("/api/admin/webhooks")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/admin/webhooks").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/webhooks").with(httpBasic("webhook.member", MEMBER_PASSWORD)))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("webhook.member", MEMBER_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com/hook\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void mutationsAreAuditedWithoutLeakingTheSecret() throws Exception {
        String id = create("https://example.com/hook", "user.hired");
        mockMvc.perform(post("/api/admin/webhooks/" + id + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted());

        mockMvc.perform(get("/api/audit").param("action", "WEBHOOK_CREATE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].actor").value("admin"))
                .andExpect(jsonPath("$.content[0].targetType").value("webhook"))
                .andExpect(jsonPath("$.content[0].targetId").value(id))
                .andExpect(jsonPath("$.content[0].details", containsString("https://example.com/hook")))
                .andExpect(jsonPath("$.content[0].details", not(containsString("whsec_"))));
        mockMvc.perform(get("/api/audit").param("action", "WEBHOOK_TEST")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].targetType").value("webhook"))
                .andExpect(jsonPath("$.content[0].targetId").value(id));

        mockMvc.perform(delete("/api/admin/webhooks/" + id).with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/api/audit").param("action", "WEBHOOK_DELETE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].targetId").value(id))
                .andExpect(jsonPath("$.content[0].details", containsString("https://example.com/hook")));
    }

    private String create(String url, String events) throws Exception {
        String body = events == null
                ? "{\"url\":\"" + url + "\"}"
                : "{\"url\":\"" + url + "\",\"events\":\"" + events + "\"}";
        MvcResult created = mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();
        return JsonPath.read(created.getResponse().getContentAsString(), "$.subscription.id");
    }
}
