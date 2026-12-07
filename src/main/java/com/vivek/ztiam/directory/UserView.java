package com.vivek.ztiam.directory;

import com.vivek.ztiam.role.Role;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Public representation of a directory user. */
public record UserView(UUID id, String username, String email, String displayName, String employeeNumber,
                       String department, boolean enabled, List<RoleView> roles, Instant createdAt,
                       Instant updatedAt) {

    public record RoleView(UUID id, String name, String description, boolean system) {

        static RoleView from(Role role) {
            return new RoleView(role.getId(), role.getName(), role.getDescription(), role.isSystem());
        }
    }
}
