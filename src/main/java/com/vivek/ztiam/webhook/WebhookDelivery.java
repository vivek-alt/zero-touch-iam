package com.vivek.ztiam.webhook;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * One outbox row per subscription/event pair. Written in the same transaction as the lifecycle
 * change; the dispatcher delivers it over HTTP and records attempts, backing off on failure.
 */
@Entity
@Table(name = "webhook_delivery")
public class WebhookDelivery {

    public static final String PENDING = "PENDING";
    public static final String DELIVERED = "DELIVERED";
    public static final String FAILED = "FAILED";

    @Id
    private UUID id;

    @Column(name = "subscription_id", nullable = false)
    private UUID subscriptionId;

    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(nullable = false, length = 4000)
    private String payload;

    @Column(nullable = false, length = 16)
    private String status = PENDING;

    @Column(nullable = false)
    private int attempts;

    @Column(name = "last_status_code")
    private Integer lastStatusCode;

    @Column(name = "last_error", length = 512)
    private String lastError;

    @Column(name = "next_attempt_at")
    private Instant nextAttemptAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "delivered_at")
    private Instant deliveredAt;

    protected WebhookDelivery() {
        // for JPA
    }

    public WebhookDelivery(UUID subscriptionId, String eventType, String payload, Instant nextAttemptAt) {
        this.subscriptionId = subscriptionId;
        this.eventType = eventType;
        this.payload = payload;
        this.nextAttemptAt = nextAttemptAt;
    }

    @PrePersist
    void onCreate() {
        if (id == null) {
            id = UUID.randomUUID();
        }
        if (createdAt == null) {
            createdAt = Instant.now();
        }
    }

    public UUID getId() {
        return id;
    }

    public UUID getSubscriptionId() {
        return subscriptionId;
    }

    public String getEventType() {
        return eventType;
    }

    public String getPayload() {
        return payload;
    }

    public String getStatus() {
        return status;
    }

    public int getAttempts() {
        return attempts;
    }

    public Integer getLastStatusCode() {
        return lastStatusCode;
    }

    public String getLastError() {
        return lastError;
    }

    public Instant getNextAttemptAt() {
        return nextAttemptAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getDeliveredAt() {
        return deliveredAt;
    }

    public boolean isPending() {
        return PENDING.equals(status);
    }

    /** Records a 2xx response: the delivery is done. */
    public void markDelivered(int statusCode, Instant when) {
        this.attempts++;
        this.lastStatusCode = statusCode;
        this.lastError = null;
        this.status = DELIVERED;
        this.deliveredAt = when;
        this.nextAttemptAt = null;
    }

    /**
     * Records a failed attempt. Retries stay {@code PENDING} with exponential backoff until
     * {@code maxAttempts} is reached, then the delivery becomes {@code FAILED}.
     */
    public void markAttemptFailed(Integer statusCode, String error, Instant now, int maxAttempts,
                                  Duration retryBase, Duration retryCap) {
        this.attempts++;
        this.lastStatusCode = statusCode;
        this.lastError = error == null ? null : error.length() > 500 ? error.substring(0, 500) : error;
        if (this.attempts >= maxAttempts) {
            this.status = FAILED;
            this.nextAttemptAt = null;
            return;
        }
        this.status = PENDING;
        long factor = 1L << Math.min(this.attempts - 1, 20);
        long delayMillis = Math.min(retryBase.toMillis() * factor, retryCap.toMillis());
        this.nextAttemptAt = now.plusMillis(Math.max(0, delayMillis));
    }

    /** Puts a finished or failed delivery back in the queue with a fresh attempt budget. */
    public void requeue(Instant now) {
        this.status = PENDING;
        this.attempts = 0;
        this.nextAttemptAt = now;
        this.lastStatusCode = null;
        this.lastError = null;
        this.deliveredAt = null;
    }
}
