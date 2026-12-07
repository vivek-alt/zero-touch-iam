package com.vivek.ztiam.web;

import com.vivek.ztiam.directory.CreateRoleRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.UserView.RoleView;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/roles")
public class AdminRoleController {

    private final DirectoryService directory;

    public AdminRoleController(DirectoryService directory) {
        this.directory = directory;
    }

    @GetMapping
    public List<RoleView> list() {
        return directory.listRoles();
    }

    @PostMapping
    public ResponseEntity<RoleView> create(@Valid @RequestBody CreateRoleRequest request) {
        RoleView created = directory.createRole(request);
        return ResponseEntity.created(URI.create("/api/admin/roles/" + created.id())).body(created);
    }
}
