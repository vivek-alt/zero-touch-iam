-- Phase 1d — TOTP second factor.
-- One enrolment per user; secrets are AES-GCM encrypted by SecretCipher, never stored in clear.
-- last_used_step enforces one-time use of an accepted code; confirmed gates the login challenge.

CREATE TABLE mfa_totp (
    user_id           UUID         NOT NULL PRIMARY KEY,
    secret_ciphertext VARCHAR(512) NOT NULL,
    confirmed         BOOLEAN      NOT NULL DEFAULT FALSE,
    last_used_step    BIGINT,
    failure_count     INT          NOT NULL DEFAULT 0,
    created_at        TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_mfa_totp_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
