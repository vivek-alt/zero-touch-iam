package com.vivek.ztiam.directory;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Self-service password change: the current password must be supplied and the new one follows the
 * same 12-character minimum as account creation.
 */
public record ChangePasswordRequest(
        @NotBlank String currentPassword,

        @NotBlank @Size(min = 12, max = 128, message = "must be at least 12 characters")
        String newPassword) {
}
