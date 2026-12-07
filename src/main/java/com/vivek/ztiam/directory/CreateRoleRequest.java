package com.vivek.ztiam.directory;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record CreateRoleRequest(
        @NotBlank @Size(min = 2, max = 50)
        @Pattern(regexp = "[A-Za-z][A-Za-z0-9_]*", message = "must start with a letter and contain letters, digits or underscore")
        String name,

        @Size(max = 255)
        String description) {
}
