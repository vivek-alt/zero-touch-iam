package com.vivek.ztiam.directory;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;

/**
 * Self-service profile edit. Absent fields ({@code null}) are left unchanged; a blank
 * {@code displayName} clears it. Username, employee number, department, roles and enabled state
 * are directory-managed and cannot be changed here.
 */
public record SelfProfileRequest(
        @Size(max = 255) String displayName,
        @Email @Size(max = 255) String email) {
}
