-- Phase 1e — reliable events: Spring Modulith transactional outbox + signed outbound webhooks.
-- event_publication follows the Spring Modulith 2.x JPA registry schema (appendix, H2/Postgres shape).
-- webhook_subscription holds the AES-GCM encrypted signing secret; webhook_delivery is the outbox
-- drained over HTTP with exponential-backoff retries.

CREATE TABLE event_publication (
    id                     UUID                        NOT NULL,
    completion_date        TIMESTAMP(9) WITH TIME ZONE,
    event_type             VARCHAR(512)                NOT NULL,
    listener_id            VARCHAR(512)                NOT NULL,
    publication_date       TIMESTAMP(9) WITH TIME ZONE NOT NULL,
    serialized_event       VARCHAR(4000)               NOT NULL,
    status                 VARCHAR(20),
    completion_attempts    INT,
    last_resubmission_date TIMESTAMP(9) WITH TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX event_publication_listener_serialized_idx
    ON event_publication (listener_id, serialized_event);

CREATE INDEX event_publication_completion_date_idx
    ON event_publication (completion_date);

CREATE TABLE webhook_subscription (
    id                UUID          NOT NULL PRIMARY KEY,
    url               VARCHAR(1024) NOT NULL,
    description       VARCHAR(255),
    events            VARCHAR(255)  NOT NULL,
    secret_ciphertext VARCHAR(512)  NOT NULL,
    active            BOOLEAN       NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE webhook_delivery (
    id               UUID          NOT NULL PRIMARY KEY,
    subscription_id  UUID          NOT NULL,
    event_type       VARCHAR(64)   NOT NULL,
    payload          VARCHAR(4000) NOT NULL,
    status           VARCHAR(16)   NOT NULL,
    attempts         INT           NOT NULL DEFAULT 0,
    last_status_code INT,
    last_error       VARCHAR(512),
    next_attempt_at  TIMESTAMP,
    created_at       TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    delivered_at     TIMESTAMP,
    CONSTRAINT fk_webhook_delivery_subscription FOREIGN KEY (subscription_id)
        REFERENCES webhook_subscription (id) ON DELETE CASCADE
);

CREATE INDEX webhook_delivery_due_idx ON webhook_delivery (status, next_attempt_at);

CREATE INDEX webhook_delivery_subscription_idx ON webhook_delivery (subscription_id, created_at);
