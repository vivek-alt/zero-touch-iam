-- Phase 1c — federated identities for OIDC just-in-time provisioning.
-- (issuer, subject) is the identity key; user_id links it to a directory account. managed_roles
-- records the roles JIT granted, so re-login removes only federation-owned roles.

CREATE TABLE federated_identities (
    id            UUID          NOT NULL PRIMARY KEY,
    issuer        VARCHAR(255)  NOT NULL,
    subject       VARCHAR(255)  NOT NULL,
    user_id       UUID          NOT NULL,
    managed_roles VARCHAR(1024),
    created_at    TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT ux_federated_identity_issuer_subject UNIQUE (issuer, subject),
    CONSTRAINT fk_federated_identity_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX ix_federated_identity_user ON federated_identities (user_id);
