package com.vivek.ztiam.scim;

import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * SCIM 2.0 {@code /Groups} endpoint. Groups are directory groups; membership changes are audited.
 */
@RestController
@RequestMapping(path = ScimConstants.BASE_PATH + "/Groups", produces = ScimConstants.MEDIA_TYPE)
public class ScimGroupController {

    private final ScimGroupService groups;

    public ScimGroupController(ScimGroupService groups) {
        this.groups = groups;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String filter,
                                    @RequestParam(required = false) Integer startIndex,
                                    @RequestParam(required = false) Integer count) {
        return groups.list(filter, startIndex, count);
    }

    @GetMapping("/{id}")
    public ResponseEntity<Map<String, Object>> get(@PathVariable UUID id) {
        return ScimResources.ok(groups.get(id));
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> create(@RequestBody Map<String, Object> body) {
        return ScimResources.created(groups.create(body));
    }

    @PatchMapping("/{id}")
    public ResponseEntity<Map<String, Object>> patch(
            @PathVariable UUID id,
            @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
            @RequestBody Map<String, Object> body) {
        return ScimResources.ok(groups.patch(id, body, ifMatch));
    }
}
