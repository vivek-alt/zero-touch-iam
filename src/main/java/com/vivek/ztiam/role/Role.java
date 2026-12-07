package com.vivek.ztiam.role;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.util.UUID;

/**
 * An RBAC role. Role names become Spring Security authorities ({@code ROLE_<NAME>}).
 */
@Entity
@Table(name = "roles")
public class Role {

    @Id
    private UUID id;

    @Column(nullable = false, unique = true, length = 100)
    private String name;

    @Column(length = 255)
    private String description;

    @Column(nullable = false)
    private boolean system;

    protected Role() {
        // for JPA
    }

    public Role(String name, String description, boolean system) {
        this.name = normalize(name);
        this.description = description;
        this.system = system;
    }

    @PrePersist
    void onCreate() {
        if (id == null) {
            id = UUID.randomUUID();
        }
        name = normalize(name);
    }

    public static String normalize(String name) {
        return name == null ? null : name.trim().toUpperCase(java.util.Locale.ROOT);
    }

    public UUID getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public boolean isSystem() {
        return system;
    }
}
