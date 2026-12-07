package com.vivek.ztiam.web;

import com.vivek.ztiam.directory.CreateGroupRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.GroupView;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/groups")
public class AdminGroupController {

    private final DirectoryService directory;

    public AdminGroupController(DirectoryService directory) {
        this.directory = directory;
    }

    @GetMapping
    public List<GroupView> list() {
        return directory.listGroups();
    }

    @PostMapping
    public ResponseEntity<GroupView> create(@Valid @RequestBody CreateGroupRequest request) {
        GroupView created = directory.createGroup(request);
        return ResponseEntity.created(URI.create("/api/admin/groups/" + created.id())).body(created);
    }

    @PutMapping("/{groupId}/members/{userId}")
    public GroupView addMember(@PathVariable UUID groupId, @PathVariable UUID userId) {
        return directory.addGroupMember(groupId, userId);
    }

    @DeleteMapping("/{groupId}/members/{userId}")
    public GroupView removeMember(@PathVariable UUID groupId, @PathVariable UUID userId) {
        return directory.removeGroupMember(groupId, userId);
    }
}
