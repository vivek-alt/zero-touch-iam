package com.vivek.ztiam.directory;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;

/**
 * Partial update: only non-null fields are applied.
 */
public record UpdateUserRequest(
        @Email @Size(max = 255) String email,
        @Size(max = 255) String displayName,
        @Size(max = 64) String employeeNumber,
        @Size(max = 120) String department,
        Boolean enabled,
        @Size(min = 12, max = 128, message = "must be at least 12 characters") String password) {
}
