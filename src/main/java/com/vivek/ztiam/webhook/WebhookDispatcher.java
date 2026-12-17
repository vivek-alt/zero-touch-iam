package com.vivek.ztiam.webhook;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;

/**
 * Drains due {@code webhook_delivery} rows: POSTs the stored payload, signed with the
 * subscription's secret, and records the outcome. Non-2xx responses, timeouts and connection
 * errors schedule an exponential-backoff retry until the attempt budget is spent.
 */
@Component
public class WebhookDispatcher {

    private static final Logger log = LoggerFactory.getLogger(WebhookDispatcher.class);
    private static final int BATCH_SIZE = 50;
    private static final String USER_AGENT = "Zero-Touch-IAM-Webhook/1";

    private final WebhookDeliveryRepository deliveries;
    private final WebhookSubscriptionRepository subscriptions;
    private final WebhookSecrets secrets;
    private final WebhookProperties properties;
    private final Clock clock;
    private final HttpClient http;

    public WebhookDispatcher(WebhookDeliveryRepository deliveries, WebhookSubscriptionRepository subscriptions,
                             WebhookSecrets secrets, WebhookProperties properties, Clock clock) {
        this.deliveries = deliveries;
        this.subscriptions = subscriptions;
        this.secrets = secrets;
        this.properties = properties;
        this.clock = clock;
        this.http = HttpClient.newBuilder()
                .connectTimeout(properties.requestTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Attempts every delivery that is due now. Runs on the scheduler in production and directly
     * from tests; returns how many were delivered.
     */
    public int dispatchDue() {
        Instant now = clock.instant();
        List<WebhookDelivery> due = deliveries
                .findByStatusAndNextAttemptAtLessThanEqualOrderByCreatedAtAsc(
                        WebhookDelivery.PENDING, now, PageRequest.of(0, BATCH_SIZE));
        int delivered = 0;
        for (WebhookDelivery delivery : due) {
            if (attempt(delivery)) {
                delivered++;
            }
        }
        return delivered;
    }

    private boolean attempt(WebhookDelivery delivery) {
        Instant now = clock.instant();
        WebhookSubscription subscription = subscriptions.findById(delivery.getSubscriptionId()).orElse(null);
        if (subscription == null || !subscription.isActive()) {
            delivery.markAttemptFailed(null, "Subscription is no longer active.",
                    now, properties.maxAttempts(), properties.retryBase(), properties.retryCap());
            deliveries.save(delivery);
            return false;
        }
        try {
            long timestamp = now.getEpochSecond();
            String signature = WebhookSigner.sign(secrets.decrypt(subscription.getSecretCiphertext()),
                    timestamp, delivery.getPayload());
            HttpRequest request = HttpRequest.newBuilder(URI.create(subscription.getUrl()))
                    .timeout(properties.requestTimeout())
                    .header("Content-Type", "application/json")
                    .header("User-Agent", USER_AGENT)
                    .header(WebhookSigner.EVENT_HEADER, delivery.getEventType())
                    .header(WebhookSigner.DELIVERY_HEADER, delivery.getId().toString())
                    .header(WebhookSigner.TIMESTAMP_HEADER, Long.toString(timestamp))
                    .header(WebhookSigner.SIGNATURE_HEADER, signature)
                    .POST(HttpRequest.BodyPublishers.ofString(delivery.getPayload(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> response = http.send(request, HttpResponse.BodyHandlers.discarding());
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                delivery.markDelivered(status, clock.instant());
                deliveries.save(delivery);
                return true;
            }
            recordFailure(delivery, status, "Subscriber answered HTTP " + status);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            recordFailure(delivery, null, "Delivery interrupted");
        } catch (Exception ex) {
            recordFailure(delivery, null, ex.getClass().getSimpleName()
                    + (ex.getMessage() == null ? "" : ": " + ex.getMessage()));
        }
        return false;
    }

    private void recordFailure(WebhookDelivery delivery, Integer statusCode, String error) {
        Instant now = clock.instant();
        Duration base = properties.retryBase();
        Duration cap = properties.retryCap();
        delivery.markAttemptFailed(statusCode, error, now, properties.maxAttempts(), base, cap);
        deliveries.save(delivery);
        if (WebhookDelivery.FAILED.equals(delivery.getStatus())) {
            log.warn("Webhook delivery {} failed permanently after {} attempt(s): {}",
                    delivery.getId(), delivery.getAttempts(), error);
        } else {
            log.info("Webhook delivery {} attempt {} failed ({}); retrying at {}",
                    delivery.getId(), delivery.getAttempts(), error, delivery.getNextAttemptAt());
        }
    }
}
