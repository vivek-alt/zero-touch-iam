package com.vivek.ztiam.webhook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

/**
 * End-to-end webhook outbox: lifecycle events fan out into deliveries, the dispatcher signs and
 * POSTs them, failures back off and eventually fail, and a manual retry recovers.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class WebhookDeliveryTest {

    private static final String ADMIN_PASSWORD = "admin123";

    private static HttpServer server;
    private static int port;
    private static final List<Received> RECEIVED = new CopyOnWriteArrayList<>();
    private static final Map<String, Integer> STATUS_BY_PATH = new ConcurrentHashMap<>();

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-webhook-delivery;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WebhookDispatcher dispatcher;

    @Autowired
    private WebhookDeliveryRepository deliveries;

    @Autowired
    private WebhookSubscriptionRepository subscriptions;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private ObjectMapper json;

    @BeforeAll
    static void startReceiver() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            var headers = exchange.getRequestHeaders();
            String path = exchange.getRequestURI().getPath();
            RECEIVED.add(new Received(path, body,
                    headers.getFirst(WebhookSigner.EVENT_HEADER),
                    headers.getFirst(WebhookSigner.DELIVERY_HEADER),
                    headers.getFirst(WebhookSigner.TIMESTAMP_HEADER),
                    headers.getFirst(WebhookSigner.SIGNATURE_HEADER),
                    headers.getFirst("Content-Type")));
            int status = STATUS_BY_PATH.getOrDefault(path, 200);
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterAll
    static void stopReceiver() {
        server.stop(0);
    }

    @BeforeEach
    void reset() {
        RECEIVED.clear();
        STATUS_BY_PATH.clear();
        deliveries.deleteAll();
        subscriptions.deleteAll();
    }

    @Test
    void lifecycleChangesFanOutToMatchingSubscriptionsAndAreSigned() throws Exception {
        Subscription all = create("/all", null);
        Subscription terminated = create("/term", "user.terminated");

        mockMvc.perform(post("/api/admin/lifecycle/demo").param("stepDelayMs", "0")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hired").value(2))
                .andExpect(jsonPath("$.moved").value(1))
                .andExpect(jsonPath("$.terminated").value(1));

        List<Map<String, Object>> allDeliveries = deliveriesOf(all.id());
        List<Map<String, Object>> termDeliveries = deliveriesOf(terminated.id());
        assertThat(allDeliveries).hasSize(4);
        assertThat(allDeliveries).extracting(d -> d.get("eventType"))
                .containsExactlyInAnyOrder("user.hired", "user.hired", "user.moved", "user.terminated");
        assertThat(allDeliveries).allSatisfy(d -> assertThat(d.get("status")).isEqualTo("PENDING"));
        assertThat(termDeliveries).hasSize(1);
        assertThat(termDeliveries.get(0).get("eventType")).isEqualTo("user.terminated");

        // Spring Modulith's outbox recorded the fan-out for our transactional listener and marked
        // it complete once the deliveries committed.
        Integer tracked = jdbc.queryForObject(
                "SELECT COUNT(*) FROM event_publication WHERE listener_id LIKE ?",
                Integer.class, "%WebhookOutboxListener%");
        Integer incomplete = jdbc.queryForObject(
                "SELECT COUNT(*) FROM event_publication WHERE listener_id LIKE ? AND completion_date IS NULL",
                Integer.class, "%WebhookOutboxListener%");
        assertThat(tracked).isEqualTo(4);
        assertThat(incomplete).isZero();

        assertThat(dispatcher.dispatchDue()).isEqualTo(5);
        assertThat(RECEIVED).hasSize(5);
        long toAll = RECEIVED.stream().filter(r -> r.path().equals("/all")).count();
        long toTerm = RECEIVED.stream().filter(r -> r.path().equals("/term")).count();
        assertThat(toAll).isEqualTo(4);
        assertThat(toTerm).isEqualTo(1);

        for (Received request : RECEIVED) {
            Subscription owner = request.path().equals("/all") ? all : terminated;
            assertThat(request.contentType()).startsWith("application/json");
            assertThat(request.signature()).isNotNull();
            assertThat(request.signature()).isEqualTo(hmac(owner.secret(), request.timestamp(), request.body()));
            assertThat(request.event()).isIn("user.hired", "user.moved", "user.terminated");
            assertThat(request.deliveryId()).isNotBlank();

            Map<String, Object> payload = json.readValue(request.body(), Map.class);
            assertThat(payload.get("type")).isEqualTo(request.event());
            assertThat(payload.get("id")).isNotNull();
            assertThat(payload.get("occurredAt")).isNotNull();
            assertThat(Instant.parse((String) payload.get("occurredAt"))).isNotNull();
        }
        Received move = RECEIVED.stream().filter(r -> r.event().equals("user.moved")).findFirst().orElseThrow();
        Map<String, Object> moveBody = json.readValue(move.body(), Map.class);
        Map<?, ?> moveData = (Map<?, ?>) moveBody.get("data");
        assertThat(moveData.get("username")).isEqualTo("priya.sharma");
        assertThat(moveData.get("action")).isEqualTo("HR_MOVE");
        @SuppressWarnings("unchecked")
        Map<String, Object> moveDetails = (Map<String, Object>) moveData.get("details");
        assertThat(moveDetails).containsEntry("toDepartment", "Platform");

        // Delivered rows are terminal; a second tick sends nothing.
        List<Map<String, Object>> delivered = deliveriesOf(all.id());
        assertThat(delivered).allSatisfy(d -> {
            assertThat(d.get("status")).isEqualTo("DELIVERED");
            assertThat(d.get("attempts")).isEqualTo(1);
            assertThat(d.get("lastStatusCode")).isEqualTo(200);
            assertThat(d.get("deliveredAt")).isNotNull();
        });
        assertThat(dispatcher.dispatchDue()).isZero();
        assertThat(RECEIVED).hasSize(5);
    }

    @Test
    void failedDeliveriesBackOffThenFailAndCanBeRetried() throws Exception {
        STATUS_BY_PATH.put("/flaky", 500);
        Subscription flaky = create("/flaky", "user.hired");

        MvcResult tested = mockMvc.perform(post("/api/admin/webhooks/" + flaky.id() + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted())
                .andReturn();
        String deliveryId = JsonPath.read(tested.getResponse().getContentAsString(), "$.id");

        assertThat(dispatcher.dispatchDue()).isZero();
        assertThat(RECEIVED).hasSize(1);
        Map<String, Object> afterFirst = delivery(flaky.id(), deliveryId);
        assertThat(afterFirst.get("status")).isEqualTo("PENDING");
        assertThat(afterFirst.get("attempts")).isEqualTo(1);
        assertThat(afterFirst.get("lastStatusCode")).isEqualTo(500);
        assertThat((String) afterFirst.get("lastError")).contains("HTTP 500");
        assertThat(afterFirst.get("nextAttemptAt")).isNotNull();

        // Backing off: an immediate tick attempts nothing.
        assertThat(dispatcher.dispatchDue()).isZero();
        assertThat(RECEIVED).hasSize(1);

        // Test config: retry-base 1s, max-attempts 2.
        Thread.sleep(1200);
        assertThat(dispatcher.dispatchDue()).isZero();
        assertThat(RECEIVED).hasSize(2);
        Map<String, Object> afterSecond = delivery(flaky.id(), deliveryId);
        assertThat(afterSecond.get("status")).isEqualTo("FAILED");
        assertThat(afterSecond.get("attempts")).isEqualTo(2);
        assertThat(afterSecond.get("nextAttemptAt")).isNull();

        assertThat(dispatcher.dispatchDue()).isZero();
        assertThat(RECEIVED).hasSize(2);

        // Operator retry: subscriber has recovered, the delivery goes through.
        STATUS_BY_PATH.put("/flaky", 200);
        mockMvc.perform(post("/api/admin/webhooks/" + flaky.id() + "/deliveries/" + deliveryId + "/retry")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.attempts").value(0));
        assertThat(dispatcher.dispatchDue()).isEqualTo(1);
        assertThat(RECEIVED).hasSize(3);
        Map<String, Object> recovered = delivery(flaky.id(), deliveryId);
        assertThat(recovered.get("status")).isEqualTo("DELIVERED");
        assertThat(recovered.get("attempts")).isEqualTo(1);
        assertThat(recovered.get("lastStatusCode")).isEqualTo(200);
    }

    @Test
    void testPingIsNotFilteredByEventSubscriptions() throws Exception {
        Subscription hiredOnly = create("/hired", "user.hired");
        mockMvc.perform(post("/api/admin/webhooks/" + hiredOnly.id() + "/test")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isAccepted());
        assertThat(dispatcher.dispatchDue()).isEqualTo(1);
        assertThat(RECEIVED).hasSize(1);
        assertThat(RECEIVED.get(0).event()).isEqualTo("webhook.test");
    }

    private record Received(String path, String body, String event, String deliveryId, String timestamp,
                            String signature, String contentType) {
    }

    private record Subscription(String id, String secret) {
    }

    private Subscription create(String path, String events) throws Exception {
        String url = "http://127.0.0.1:" + port + path;
        String body = events == null
                ? "{\"url\":\"" + url + "\"}"
                : "{\"url\":\"" + url + "\",\"events\":\"" + events + "\"}";
        MvcResult created = mockMvc.perform(post("/api/admin/webhooks")
                        .with(httpBasic("admin", ADMIN_PASSWORD))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();
        String document = created.getResponse().getContentAsString();
        return new Subscription(JsonPath.read(document, "$.subscription.id"),
                JsonPath.read(document, "$.secret"));
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> deliveriesOf(String subscriptionId) throws Exception {
        MvcResult result = mockMvc.perform(get("/api/admin/webhooks/" + subscriptionId + "/deliveries")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andReturn();
        return json.readValue(result.getResponse().getContentAsString(), List.class);
    }

    private Map<String, Object> delivery(String subscriptionId, String deliveryId) throws Exception {
        return deliveriesOf(subscriptionId).stream()
                .filter(delivery -> deliveryId.equals(delivery.get("id")))
                .findFirst()
                .orElseThrow();
    }

    /** Independent HMAC implementation so the test does not just mirror the production helper. */
    private static String hmac(String secret, String timestamp, String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
        return "sha256=" + HexFormat.of().formatHex(digest);
    }
}
