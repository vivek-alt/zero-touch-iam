-- Phase 1a — directory (roles, groups) + append-only, hash-chained audit trail.
-- Audit rows are never updated or deleted by the application; see AuditService.

CREATE TABLE roles (
    id          UUID         NOT NULL PRIMARY KEY,
    name        VARCHAR(100) NOT NULL UNIQUE,
    description VARCHAR(255),
    system      BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);

CREATE TABLE directory_groups (
    id          UUID         NOT NULL PRIMARY KEY,
    name        VARCHAR(150) NOT NULL UNIQUE,
    description VARCHAR(255),
    created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE group_members (
    group_id UUID NOT NULL,
    user_id  UUID NOT NULL,
    PRIMARY KEY (group_id, user_id),
    CONSTRAINT fk_group_members_group FOREIGN KEY (group_id) REFERENCES directory_groups (id) ON DELETE CASCADE,
    CONSTRAINT fk_group_members_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE audit_events (
    id              UUID          NOT NULL PRIMARY KEY,
    seq             BIGINT        NOT NULL UNIQUE,
    occurred_at_ms  BIGINT        NOT NULL,
    actor           VARCHAR(255)  NOT NULL,
    action          VARCHAR(64)   NOT NULL,
    target_type     VARCHAR(64),
    target_id       VARCHAR(255),
    outcome         VARCHAR(16)   NOT NULL,
    details         VARCHAR(2000),
    prev_hash       VARCHAR(64)   NOT NULL,
    hash            VARCHAR(64)   NOT NULL
);

CREATE INDEX idx_audit_events_occurred_at ON audit_events (occurred_at_ms);
CREATE INDEX idx_audit_events_target ON audit_events (target_type, target_id);
