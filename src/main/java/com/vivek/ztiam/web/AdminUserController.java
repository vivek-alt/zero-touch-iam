package com.vivek.ztiam.web;

import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.SetRolesRequest;
import com.vivek.ztiam.directory.UpdateUserRequest;
import com.vivek.ztiam.directory.UserView;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Admin directory API for users (ADMIN only, enforced in SecurityConfig).
 */
@RestController
@RequestMapping("/api/admin/users")
public class AdminUserController {

    private final DirectoryService directory;

    public AdminUserController(DirectoryService directory) {
        this.directory = directory;
    }

    @GetMapping
    public PagedResponse<UserView> list(@RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "20") int size,
                                        @RequestParam(required = false) String q) {
        return directory.listUsers(q, page, size);
    }

    @GetMapping("/{id}")
    public UserView get(@PathVariable UUID id) {
        return directory.getUser(id);
    }

    @PostMapping
    public ResponseEntity<UserView> create(@Valid @RequestBody CreateUserRequest request) {
        UserView created = directory.createUser(request);
        return ResponseEntity
                .created(URI.create("/api/admin/users/" + created.id()))
                .body(created);
    }

    @PatchMapping("/{id}")
    public UserView update(@PathVariable UUID id, @Valid @RequestBody UpdateUserRequest request) {
        return directory.updateUser(id, request);
    }

    @PutMapping("/{id}/roles")
    public UserView setRoles(@PathVariable UUID id, @Valid @RequestBody SetRolesRequest request) {
        return directory.setUserRoles(id, request);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable UUID id) {
        directory.deleteUser(id);
    }
}
