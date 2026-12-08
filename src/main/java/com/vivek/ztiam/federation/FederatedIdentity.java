package com.vivek.ztiam.federation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Links an upstream OIDC identity ({@code issuer} + {@code subject}) to a directory user.
 *
 * <p>The link, not the email address, is the identity key: it survives email changes and prevents
 * one tenant's assertion from claiming another tenant's account. {@code managed_roles} records
 * which roles JIT granted last time, so a re-login removes only roles that federation itself
 * introduced and never strips a role an administrator assigned by hand.</p>
 */
@Entity
@Table(name = "federated_identities")
public class FederatedIdentity {

    @Id
    private UUID id;

    @Column(nullable = false, length = 255)
    private String issuer;

    @Column(nullable = false, length = 255)
    private String subject;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "managed_roles", length = 1024)
    private String managedRoles;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_login_at", nullable = false)
    private Instant lastLoginAt;

    protected FederatedIdentity() {
        // for JPA
    }

    public FederatedIdentity(String issuer, String subject, UUID userId) {
        this.issuer = issuer;
        this.subject = subject;
        this.userId = userId;
    }

    @PrePersist
    void onCreate() {
        if (id == null) {
            id = UUID.randomUUID();
        }
        createdAt = Instant.now();
        lastLoginAt = createdAt;
    }

    public void touch() {
        lastLoginAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public String getIssuer() {
        return issuer;
    }

    public String getSubject() {
        return subject;
    }

    public UUID getUserId() {
        return userId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getLastLoginAt() {
        return lastLoginAt;
    }

    public Set<String> managedRoleSet() {
        if (managedRoles == null || managedRoles.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(managedRoles.split(","))
                .map(String::trim)
                .filter(role -> !role.isEmpty())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    public void setManagedRoles(Set<String> roles) {
        this.managedRoles = roles == null || roles.isEmpty() ? null : String.join(",", roles);
    }
}
