package com.vivek.ztiam.directory;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.util.List;

public record SetRolesRequest(@NotEmpty List<@NotBlank String> roles) {
}
