package com.vivek.ztiam.webhook;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/**
 * A subscriber to lifecycle events. The signing secret is stored AES-GCM encrypted and is only
 * revealed once, in the creation response.
 */
@Entity
@Table(name = "webhook_subscription")
public class WebhookSubscription {

    @Id
    private UUID id;

    @Column(nullable = false, length = 1024)
    private String url;

    @Column(length = 255)
    private String description;

    /** Comma-separated event names, or {@code *} for every event. */
    @Column(nullable = false, length = 255)
    private String events;

    @Column(name = "secret_ciphertext", nullable = false, length = 512)
    private String secretCiphertext;

    @Column(nullable = false)
    private boolean active = true;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected WebhookSubscription() {
        // for JPA
    }

    public WebhookSubscription(String url, String description, String events, String secretCiphertext) {
        this.url = url;
        this.description = description;
        this.events = events;
        this.secretCiphertext = secretCiphertext;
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

    public String getUrl() {
        return url;
    }

    public String getDescription() {
        return description;
    }

    public String getEvents() {
        return events;
    }

    public String getSecretCiphertext() {
        return secretCiphertext;
    }

    public boolean isActive() {
        return active;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
