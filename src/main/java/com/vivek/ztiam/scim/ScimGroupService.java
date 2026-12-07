package com.vivek.ztiam.scim;

import com.vivek.ztiam.directory.CreateGroupRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.GroupView;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SCIM 2.0 {@code Group} resource handling. Membership changes go through the directory service,
 * so they land in the audit trail like any other directory mutation.
 *
 * <p>Group renames are rejected: {@code displayName} is the directory's stable group key and no
 * rename operation exists yet.</p>
 */
@Service
public class ScimGroupService {

    private static final int DEFAULT_PAGE_SIZE = 100;
    private static final int MAX_PAGE_SIZE = 200;

    private final DirectoryService directory;

    public ScimGroupService(DirectoryService directory) {
        this.directory = directory;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(String filterExpression, Integer startIndex, Integer count) {
        ScimFilter filter = ScimFilter.parse(filterExpression);
        int start = startIndex == null || startIndex < 1 ? 1 : startIndex;
        int pageSize = count == null || count < 1 ? DEFAULT_PAGE_SIZE : Math.min(count, MAX_PAGE_SIZE);

        List<GroupView> matching = directory.listGroups().stream()
                .filter(group -> filter.matches(path -> attribute(group, path)))
                .toList();
        List<Map<String, Object>> resources = matching.stream()
                .skip((long) start - 1)
                .limit(pageSize)
                .map(this::toResource)
                .toList();

        Map<String, Object> body = ScimValues.newMap();
        body.put("schemas", List.of(ScimConstants.LIST_RESPONSE));
        body.put("totalResults", matching.size());
        body.put("itemsPerPage", resources.size());
        body.put("startIndex", start);
        body.put("Resources", resources);
        return body;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id) {
        return toResource(directory.getGroup(id));
    }

    public String version(UUID id) {
        return version(directory.getGroup(id));
    }

    public String version(GroupView group) {
        return ScimResources.version(group.createdAt(), group.id(), group.name(), group.description(),
                group.members().stream().map(member -> member.id().toString()).sorted().toList());
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body) {
        String displayName = ScimValues.text(body.get("displayName"));
        if (displayName == null || displayName.isBlank()) {
            throw ScimException.invalidValue("'displayName' is required.");
        }
        String name = displayName.trim();
        if (name.length() < 2 || name.length() > 150) {
            throw ScimException.invalidValue("'displayName' must be 2-150 characters.");
        }

        GroupView created = directory.createGroup(new CreateGroupRequest(name, null));
        for (UUID member : memberIds(body.get("members"))) {
            created = directory.addGroupMember(created.id(), member);
        }
        return toResource(created);
    }

    @Transactional
    public Map<String, Object> patch(UUID id, Map<String, Object> body, String ifMatch) {
        GroupView group = directory.getGroup(id);
        if (!ScimResources.matchesVersion(ifMatch, version(group))) {
            throw ScimException.preconditionFailed(
                    "The group has changed since the version supplied in If-Match.");
        }
        for (Map<String, Object> operation : ScimPatch.operations(body)) {
            ScimPatch.Op op = ScimPatch.Op.parse(operation);
            String path = ScimValues.text(operation.get("path"));
            Object value = operation.get("value");
            if (op == ScimPatch.Op.REMOVE) {
                remove(group.id(), path, value);
            } else if (path == null || path.isBlank()) {
                for (Map.Entry<String, Object> attribute : ScimValues.asMap(value).entrySet()) {
                    applyValue(group, attribute.getKey(), attribute.getValue(), op == ScimPatch.Op.ADD);
                }
            } else {
                applyValue(group, path, value, op == ScimPatch.Op.ADD);
            }
            // Re-read so later operations in the same request see the membership just written.
            group = directory.getGroup(id);
        }
        return get(id);
    }

    public Map<String, Object> toResource(GroupView group) {
        Map<String, Object> resource = ScimValues.newMap();
        resource.put("schemas", List.of(ScimConstants.GROUP_SCHEMA));
        resource.put("id", group.id().toString());
        resource.put("displayName", group.name());
        resource.put("members", group.members().stream()
                .map(member -> ScimValues.nonNull(
                        "value", member.id().toString(),
                        "display", member.username(),
                        "$ref", ScimResources.location("Users", member.id())))
                .toList());
        resource.put("meta", ScimValues.nonNull(
                "resourceType", "Group",
                "created", group.createdAt() == null ? null : group.createdAt().toString(),
                "lastModified", group.createdAt() == null ? null : group.createdAt().toString(),
                "location", ScimResources.location("Groups", group.id()),
                "version", version(group)));
        return resource;
    }

    // --------------------------------------------------------------- patching

    private void applyValue(GroupView group, String path, Object value, boolean add) {
        ScimPath ref = ScimPath.parse(path);
        switch (ref.name()) {
            case "displayname" -> requireSameGroupName(group, value);
            case "members" -> {
                Set<UUID> desired = new LinkedHashSet<>();
                if (!add) {
                    // "replace members" is a full resync: drop anyone not in the supplied list.
                    for (GroupView.MemberView member : group.members()) {
                        desired.add(member.id());
                    }
                    Set<UUID> supplied = new LinkedHashSet<>(memberIds(value));
                    for (UUID member : new ArrayList<>(desired)) {
                        if (!supplied.contains(member)) {
                            directory.removeGroupMember(group.id(), member);
                        }
                    }
                    desired = supplied;
                } else {
                    for (GroupView.MemberView member : group.members()) {
                        desired.add(member.id());
                    }
                    desired.addAll(memberIds(value));
                }
                for (UUID member : desired) {
                    directory.addGroupMember(group.id(), member);
                }
            }
            default -> throw ScimException.invalidSyntax(
                    "Attribute '" + ref.name() + "' is not writable over SCIM.");
        }
    }

    private void remove(UUID groupId, String path, Object value) {
        if (path == null || path.isBlank()) {
            throw ScimException.invalidSyntax("A 'remove' operation requires a 'path'.");
        }
        ScimPath ref = ScimPath.parse(path);
        switch (ref.name()) {
            case "members" -> {
                List<UUID> removals = new ArrayList<>();
                if (ref.filterValue() != null) {
                    removals.add(parseId(ref.filterValue()));
                }
                removals.addAll(memberIds(value));
                if (removals.isEmpty()) {
                    throw ScimException.invalidSyntax(
                            "A 'remove' on 'members' needs a value or a 'value eq \"...\"' path filter.");
                }
                for (UUID member : removals) {
                    directory.removeGroupMember(groupId, member);
                }
            }
            case "displayname" -> throw ScimException.invalidValue(
                    "'displayName' is required and cannot be removed.");
            default -> throw ScimException.invalidSyntax(
                    "Attribute '" + ref.name() + "' is not writable over SCIM.");
        }
    }

    private static void requireSameGroupName(GroupView group, Object value) {
        String requested = ScimValues.text(value);
        if (requested != null && !requested.trim().equalsIgnoreCase(group.name())) {
            throw ScimException.mutability(
                    "'displayName' is the stable group name and cannot be changed over SCIM.");
        }
    }

    // ---------------------------------------------------------------- helpers

    private Object attribute(GroupView group, String path) {
        return switch (path.toLowerCase(Locale.ROOT)) {
            case "id" -> group.id().toString();
            case "displayname" -> group.name();
            case "members", "members.value" -> group.members().stream()
                    .map(member -> member.id().toString())
                    .toList();
            default -> null;
        };
    }

    private static List<UUID> memberIds(Object value) {
        List<UUID> ids = new ArrayList<>();
        for (Object item : ScimValues.asList(value)) {
            String raw = item instanceof Map<?, ?> map ? ScimValues.text(map.get("value")) : ScimValues.text(item);
            if (raw == null || raw.isBlank()) {
                continue;
            }
            ids.add(parseId(raw));
        }
        return ids;
    }

    private static UUID parseId(String raw) {
        try {
            return UUID.fromString(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw ScimException.invalidValue("'" + raw + "' is not a valid resource id.");
        }
    }
}
