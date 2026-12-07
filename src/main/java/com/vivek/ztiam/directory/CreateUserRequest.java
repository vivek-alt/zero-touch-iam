package com.vivek.ztiam.directory;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;

public record CreateUserRequest(
        @NotBlank @Size(min = 3, max = 64)
        @Pattern(regexp = "[A-Za-z0-9._-]+", message = "may contain letters, digits, dot, underscore and dash")
        String username,

        @NotBlank @Email @Size(max = 255)
        String email,

        @Size(max = 255)
        String displayName,

        @Size(max = 64)
        String employeeNumber,

        @Size(max = 120)
        String department,

        @NotBlank @Size(min = 12, max = 128, message = "must be at least 12 characters")
        String password,

        List<String> roles) {
}
