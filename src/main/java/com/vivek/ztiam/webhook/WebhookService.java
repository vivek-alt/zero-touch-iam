package com.vivek.ztiam.webhook;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.lifecycle.UserLifecycleEvent;
import com.vivek.ztiam.web.ConflictException;
import com.vivek.ztiam.web.InvalidRequestException;
import com.vivek.ztiam.web.ResourceNotFoundException;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/**
 * Webhook subscriptions and their outbox. Lifecycle changes fan out into PENDING delivery rows in
 * the same transaction as the change (through {@link #enqueueLifecycle}); the HTTP side happens
 * later in {@link WebhookDispatcher}, so a slow or down subscriber can never block a hire or a
 * termination.
 */
@Service
public class WebhookService {

    public static final String TEST_EVENT = "webhook.test";
    static final String WILDCARD = "*";
    private static final Map<String, String> ACTION_TO_EVENT = Map.of(
            AuditActions.HR_HIRE, "user.hired",
            AuditActions.HR_MOVE, "user.moved",
            AuditActions.HR_TERMINATION, "user.terminated");
    private static final String SUPPORTED_EVENTS = String.join(", ", ACTION_TO_EVENT.values());

    private final WebhookSubscriptionRepository subscriptions;
    private final WebhookDeliveryRepository deliveries;
    private final WebhookSecrets secrets;
    private final AuditService audit;
    private final ObjectMapper json;
    private final Clock clock;

    public WebhookService(WebhookSubscriptionRepository subscriptions, WebhookDeliveryRepository deliveries,
                          WebhookSecrets secrets, AuditService audit, ObjectMapper json, Clock clock) {
        this.subscriptions = subscriptions;
        this.deliveries = deliveries;
        this.secrets = secrets;
        this.audit = audit;
        this.json = json;
        this.clock = clock;
    }

    @Transactional
    public CreatedWebhook create(String url, String description, String events) {
        String normalizedUrl = normalizeUrl(url);
        String normalizedEvents = normalizeEvents(events);
        String normalizedDescription = description == null || description.isBlank() ? null : description.trim();
        String secret = secrets.newSecret();

        WebhookSubscription saved = subscriptions.save(new WebhookSubscription(
                normalizedUrl, normalizedDescription, normalizedEvents, secrets.encrypt(secret)));
        audit.append(AuditActions.WEBHOOK_CREATE, "webhook", saved.getId().toString(),
                Map.of("url", normalizedUrl, "events", normalizedEvents));
        // The plaintext secret exists only in this response; at rest it is AES-GCM encrypted.
        return new CreatedWebhook(WebhookSubscriptionView.from(saved), secret);
    }

    @Transactional(readOnly = true)
    public List<WebhookSubscriptionView> list() {
        return subscriptions.findAllByOrderByCreatedAtAsc().stream()
                .map(WebhookSubscriptionView::from)
                .toList();
    }

    @Transactional
    public void delete(UUID subscriptionId) {
        WebhookSubscription subscription = require(subscriptionId);
        deliveries.deleteBySubscriptionId(subscriptionId);
        subscriptions.delete(subscription);
        audit.append(AuditActions.WEBHOOK_DELETE, "webhook", subscriptionId.toString(),
                Map.of("url", subscription.getUrl()));
    }

    @Transactional
    public WebhookDeliveryView enqueueTest(UUID subscriptionId) {
        WebhookSubscription subscription = require(subscriptionId);
        Instant now = clock.instant();
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("id", UUID.randomUUID().toString());
        envelope.put("type", TEST_EVENT);
        envelope.put("occurredAt", now.toString());
        envelope.put("data", Map.of("message", "Test delivery from Zero-Touch IAM"));
        WebhookDelivery saved = deliveries.save(new WebhookDelivery(
                subscription.getId(), TEST_EVENT, writeJson(envelope), now));
        audit.append(AuditActions.WEBHOOK_TEST, "webhook", subscriptionId.toString(),
                Map.of("url", subscription.getUrl()));
        return WebhookDeliveryView.from(saved);
    }

    @Transactional
    public WebhookDeliveryView retry(UUID subscriptionId, UUID deliveryId) {
        require(subscriptionId);
        WebhookDelivery delivery = deliveries.findByIdAndSubscriptionId(deliveryId, subscriptionId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook delivery",
                        "No delivery '" + deliveryId + "' for subscription " + subscriptionId + "."));
        if (delivery.isPending()) {
            throw new ConflictException("Delivery already pending",
                    "Delivery " + deliveryId + " is queued and will be attempted by the dispatcher.");
        }
        delivery.requeue(clock.instant());
        WebhookDelivery saved = deliveries.save(delivery);
        audit.append(AuditActions.WEBHOOK_DELIVERY_RETRY, "webhook", subscriptionId.toString(),
                Map.of("deliveryId", deliveryId.toString(), "event", delivery.getEventType()));
        return WebhookDeliveryView.from(saved);
    }

    @Transactional(readOnly = true)
    public List<WebhookDeliveryView> deliveries(UUID subscriptionId, int limit) {
        require(subscriptionId);
        int bounded = Math.clamp(limit, 1, 100);
        return deliveries
                .findBySubscriptionIdOrderByCreatedAtDesc(subscriptionId, PageRequest.of(0, bounded))
                .stream()
                .map(WebhookDeliveryView::from)
                .toList();
    }

    /**
     * Fans a lifecycle event out to matching subscriptions as PENDING deliveries. Called from the
     * transactional outbox listener, so the rows commit with the lifecycle change.
     */
    @Transactional
    public int enqueueLifecycle(UserLifecycleEvent event) {
        String eventType = ACTION_TO_EVENT.get(event.action());
        if (eventType == null) {
            return 0;
        }
        Instant now = clock.instant();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("username", event.username());
        data.put("action", event.action());
        data.put("details", event.details() == null ? Map.of() : event.details());
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("id", UUID.randomUUID().toString());
        envelope.put("type", eventType);
        envelope.put("occurredAt", now.toString());
        envelope.put("data", data);
        String payload = writeJson(envelope);

        int queued = 0;
        for (WebhookSubscription subscription : subscriptions.findByActiveTrueOrderByCreatedAtAsc()) {
            if (matches(subscription.getEvents(), eventType)) {
                deliveries.save(new WebhookDelivery(subscription.getId(), eventType, payload, now));
                queued++;
            }
        }
        return queued;
    }

    @Transactional(readOnly = true)
    public long pendingDeliveries() {
        return deliveries.countByStatus(WebhookDelivery.PENDING);
    }

    private WebhookSubscription require(UUID subscriptionId) {
        return subscriptions.findById(subscriptionId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook subscription",
                        "No webhook subscription with id " + subscriptionId + "."));
    }

    static boolean matches(String filter, String eventType) {
        if (filter == null || filter.equals(WILDCARD)) {
            return true;
        }
        for (String token : filter.split(",")) {
            if (token.trim().equals(eventType)) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeUrl(String raw) {
        String candidate = raw == null ? "" : raw.trim();
        if (candidate.isEmpty()) {
            throw new InvalidRequestException("Invalid webhook URL", "url must not be blank.");
        }
        if (candidate.length() > 1024) {
            throw new InvalidRequestException("Invalid webhook URL", "url must be at most 1024 characters.");
        }
        URI uri;
        try {
            uri = new URI(candidate);
        } catch (URISyntaxException ex) {
            throw new InvalidRequestException("Invalid webhook URL", "url is not a valid URI.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new InvalidRequestException("Invalid webhook URL", "url must use http or https.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new InvalidRequestException("Invalid webhook URL", "url must include a host.");
        }
        if (uri.getUserInfo() != null) {
            throw new InvalidRequestException("Invalid webhook URL", "url must not embed credentials.");
        }
        return candidate;
    }

    private static String normalizeEvents(String raw) {
        if (raw == null || raw.isBlank()) {
            return WILDCARD;
        }
        LinkedHashSet<String> chosen = new LinkedHashSet<>();
        for (String part : raw.split(",")) {
            String token = part.trim().toLowerCase(Locale.ROOT);
            if (token.isEmpty()) {
                continue;
            }
            if (token.equals(WILDCARD)) {
                return WILDCARD;
            }
            if (!ACTION_TO_EVENT.containsValue(token)) {
                throw new InvalidRequestException("Unsupported webhook event",
                        "'" + token + "' is not supported. Use " + SUPPORTED_EVENTS + " or '*'.");
            }
            chosen.add(token);
        }
        return chosen.isEmpty() ? WILDCARD : String.join(",", chosen);
    }

    private String writeJson(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (RuntimeException ex) {
            throw new IllegalStateException("Could not serialize the webhook payload", ex);
        }
    }

    public record WebhookSubscriptionView(UUID id, String url, String description, String events,
                                          boolean active, Instant createdAt) {

        static WebhookSubscriptionView from(WebhookSubscription subscription) {
            return new WebhookSubscriptionView(subscription.getId(), subscription.getUrl(),
                    subscription.getDescription(), subscription.getEvents(), subscription.isActive(),
                    subscription.getCreatedAt());
        }
    }

    /** Returned once on creation: the subscription plus the only copy of its signing secret. */
    public record CreatedWebhook(WebhookSubscriptionView subscription, String secret) {
    }

    public record WebhookDeliveryView(UUID id, UUID subscriptionId, String eventType, String status,
                                      int attempts, Integer lastStatusCode, String lastError,
                                      Instant nextAttemptAt, Instant createdAt, Instant deliveredAt) {

        static WebhookDeliveryView from(WebhookDelivery delivery) {
            return new WebhookDeliveryView(delivery.getId(), delivery.getSubscriptionId(),
                    delivery.getEventType(), delivery.getStatus(), delivery.getAttempts(),
                    delivery.getLastStatusCode(), delivery.getLastError(), delivery.getNextAttemptAt(),
                    delivery.getCreatedAt(), delivery.getDeliveredAt());
        }
    }
}
