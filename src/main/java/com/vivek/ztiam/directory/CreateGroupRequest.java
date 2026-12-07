package com.vivek.ztiam.directory;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record CreateGroupRequest(
        @NotBlank @Size(min = 2, max = 150) String name,
        @Size(max = 255) String description) {
}
