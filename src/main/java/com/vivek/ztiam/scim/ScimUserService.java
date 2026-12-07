package com.vivek.ztiam.scim;

import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.SetRolesRequest;
import com.vivek.ztiam.directory.UpdateUserRequest;
import com.vivek.ztiam.directory.UserView;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SCIM 2.0 {@code User} resource handling (RFC 7644 §3.3–3.9).
 *
 * <p>Every write is delegated to {@link DirectoryService}, so SCIM-provisioned changes are audited
 * exactly like console changes and the directory stays the single source of truth.</p>
 */
@Service
public class ScimUserService {

    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9._-]{3,64}");
    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Sentinel meaning "clear this attribute"; the directory maps blank input to null. */
    private static final String CLEAR = "";

    private static final String ENTERPRISE_PREFIX =
            ScimConstants.ENTERPRISE_USER_SCHEMA.toLowerCase(Locale.ROOT);

    private static final int DEFAULT_PAGE_SIZE = 100;
    private static final int MAX_PAGE_SIZE = 200;

    private final DirectoryService directory;

    public ScimUserService(DirectoryService directory) {
        this.directory = directory;
    }

    // ------------------------------------------------------------- queries

    @Transactional(readOnly = true)
    public Map<String, Object> list(String filterExpression, Integer startIndex, Integer count) {
        ScimFilter filter = ScimFilter.parse(filterExpression);
        int start = startIndex == null || startIndex < 1 ? 1 : startIndex;
        int pageSize = count == null || count < 1 ? DEFAULT_PAGE_SIZE : Math.min(count, MAX_PAGE_SIZE);

        List<UserView> matching = directory.listAllUsers().stream()
                .filter(user -> filter.matches(path -> attribute(user, path)))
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
        return toResource(directory.getUser(id));
    }

    public String version(UUID id) {
        return version(directory.getUser(id));
    }

    public String version(UserView user) {
        return ScimResources.version(user.updatedAt(), user.id(), user.username(), user.email(),
                user.displayName(), user.employeeNumber(), user.department(), user.enabled(),
                roleNames(user.roles()));
    }

    // ------------------------------------------------------------- writes

    @Transactional
    public Map<String, Object> create(Map<String, Object> body) {
        String username = ScimValues.text(body.get("userName"));
        if (username == null || username.isBlank()) {
            throw ScimException.invalidValue("'userName' is required.");
        }
        username = username.trim();
        if (!USERNAME.matcher(username).matches()) {
            throw ScimException.invalidValue(
                    "'userName' must be 3-64 characters of letters, digits, dot, underscore or dash.");
        }
        String email = requireEmail(body);
        Boolean active = ScimValues.asBoolean(body.getOrDefault("active", Boolean.TRUE));
        if (active == null) {
            throw ScimException.invalidValue("'active' must be a boolean.");
        }

        String password = ScimValues.text(body.get("password"));
        if (password == null || password.isBlank()) {
            password = randomPassword();
        } else if (password.length() < 12) {
            throw ScimException.invalidValue("'password' must be at least 12 characters.");
        }

        List<String> roles = normalizeRoles(roleNames(body.get("roles")));
        UserView created = directory.createUser(new CreateUserRequest(
                username,
                email,
                displayName(body),
                employeeNumber(body),
                department(body),
                password,
                roles.isEmpty() ? null : roles));

        if (!active) {
            created = directory.updateUser(created.id(),
                    new UpdateUserRequest(null, null, null, null, false, null));
        }
        return toResource(created);
    }

    @Transactional
    public Map<String, Object> replace(UUID id, Map<String, Object> body, String ifMatch) {
        UserView current = directory.getUser(id);
        verifyIfMatch(current, ifMatch);

        String username = ScimValues.text(body.get("userName"));
        if (ScimValues.hasText(username) && !username.trim().equalsIgnoreCase(current.username())) {
            throw ScimException.mutability("'userName' is the stable directory login and cannot be changed over SCIM.");
        }
        String email = body.containsKey("emails") ? requireEmail(body) : null;
        Boolean active = body.containsKey("active") ? ScimValues.asBoolean(body.get("active")) : null;
        if (body.containsKey("active") && active == null) {
            throw ScimException.invalidValue("'active' must be a boolean.");
        }
        List<String> roles = body.containsKey("roles") ? normalizeRoles(roleNames(body.get("roles"))) : null;
        if (roles != null && roles.isEmpty()) {
            throw ScimException.invalidValue("A user must keep at least one role.");
        }

        directory.updateUser(id, new UpdateUserRequest(
                email,
                body.containsKey("displayName") || body.containsKey("name") ? displayName(body) : null,
                employeeNumber(body),
                department(body),
                active,
                null));
        if (roles != null && !roles.equals(roleNames(current.roles()))) {
            directory.setUserRoles(id, new SetRolesRequest(roles));
        }
        return get(id);
    }

    @Transactional
    public Map<String, Object> patch(UUID id, Map<String, Object> body, String ifMatch) {
        UserView current = directory.getUser(id);
        verifyIfMatch(current, ifMatch);

        Draft draft = Draft.of(current);
        for (Map<String, Object> operation : ScimPatch.operations(body)) {
            apply(draft, operation);
        }

        boolean rolesChanged = !draft.roles.equals(roleNames(current.roles()));
        if (rolesChanged && draft.roles.isEmpty()) {
            throw ScimException.invalidValue("A user must keep at least one role.");
        }

        directory.updateUser(id, new UpdateUserRequest(draft.email, draft.displayName,
                draft.employeeNumber, draft.department, draft.enabled, null));
        if (rolesChanged) {
            directory.setUserRoles(id, new SetRolesRequest(draft.roles));
        }
        return get(id);
    }

    @Transactional
    public void delete(UUID id, String ifMatch) {
        UserView current = directory.getUser(id);
        verifyIfMatch(current, ifMatch);
        directory.deleteUser(id);
    }

    // ---------------------------------------------------------- resource map

    public Map<String, Object> toResource(UserView user) {
        Map<String, Object> resource = ScimValues.newMap();
        resource.put("schemas", List.of(ScimConstants.USER_SCHEMA, ScimConstants.ENTERPRISE_USER_SCHEMA));
        resource.put("id", user.id().toString());
        if (user.employeeNumber() != null) {
            resource.put("externalId", user.employeeNumber());
        }
        resource.put("userName", user.username());
        resource.put("name", ScimValues.nonNull("formatted",
                user.displayName() == null ? user.username() : user.displayName()));
        if (user.displayName() != null) {
            resource.put("displayName", user.displayName());
        }
        resource.put("emails", List.of(ScimValues.nonNull(
                "value", user.email(), "type", "work", "primary", Boolean.TRUE)));
        resource.put("active", user.enabled());
        resource.put("roles", user.roles().stream()
                .map(role -> ScimValues.nonNull("value", role.name(), "display", role.name(),
                        "type", "directory"))
                .toList());
        resource.put("meta", ScimValues.nonNull(
                "resourceType", "User",
                "created", user.createdAt() == null ? null : user.createdAt().toString(),
                "lastModified", user.updatedAt() == null ? null : user.updatedAt().toString(),
                "location", ScimResources.location("Users", user.id()),
                "version", version(user)));

        Map<String, Object> enterprise = ScimValues.nonNull(
                "employeeNumber", user.employeeNumber(),
                "department", user.department());
        if (!enterprise.isEmpty()) {
            resource.put(ScimConstants.ENTERPRISE_USER_SCHEMA, enterprise);
        }
        return resource;
    }

    // ------------------------------------------------------------- patching

    private void apply(Draft draft, Map<String, Object> operation) {
        ScimPatch.Op op = ScimPatch.Op.parse(operation);
        String path = ScimValues.text(operation.get("path"));
        Object value = operation.get("value");
        switch (op) {
            case ADD -> applyValue(draft, path, value, true);
            case REPLACE -> applyValue(draft, path, value, false);
            case REMOVE -> applyRemove(draft, path, value);
        }
    }

    private void applyValue(Draft draft, String path, Object value, boolean add) {
        if (path == null || path.isBlank()) {
            Map<String, Object> attributes = ScimValues.asMap(value);
            if (attributes.isEmpty()) {
                throw ScimException.invalidSyntax("A PATCH operation without 'path' requires an object value.");
            }
            attributes.forEach((attribute, item) -> applyValue(draft, attribute, item, add));
            return;
        }
        ScimPath ref = ScimPath.parse(path);
        String name = normalizeExtension(ref.name());
        if (name.equals(ENTERPRISE_PREFIX) && value instanceof Map<?, ?>) {
            // The whole enterprise extension supplied as one object: apply its sub-attributes.
            ScimValues.asMap(value).forEach((attribute, item) -> applyValue(draft, attribute, item, add));
            return;
        }
        switch (name) {
            case "username" -> {
                String username = ScimValues.text(value);
                if (username != null && !username.trim().equalsIgnoreCase(draft.username)) {
                    throw ScimException.mutability(
                            "'userName' is the stable directory login and cannot be changed over SCIM.");
                }
            }
            case "displayname", "name.formatted" -> draft.displayName = ScimValues.text(value);
            case "name" -> draft.displayName = formattedName(ScimValues.asMap(value));
            case "emails", "emails.value" -> {
                String email = emailValue(value);
                if (email == null || email.isBlank()) {
                    throw ScimException.invalidValue("'emails' requires a value.");
                }
                draft.email = requireValidEmail(email);
            }
            case "active" -> {
                Boolean active = ScimValues.asBoolean(value);
                if (active == null) {
                    throw ScimException.invalidValue("'active' must be a boolean.");
                }
                draft.enabled = active;
            }
            case "externalid", "employeenumber" -> draft.employeeNumber = blankToClear(ScimValues.text(value));
            case "department" -> draft.department = blankToClear(ScimValues.text(value));
            case "roles" -> {
                List<String> names = normalizeRoles(roleNames(value));
                draft.roles = add ? normalizeRoles(merge(draft.roles, names)) : names;
            }
            default -> throw ScimException.invalidSyntax(
                    "Attribute '" + ref.name() + "' is not writable over SCIM.");
        }
    }

    private void applyRemove(Draft draft, String path, Object value) {
        if (path == null || path.isBlank()) {
            throw ScimException.invalidSyntax("A 'remove' operation requires a 'path'.");
        }
        ScimPath ref = ScimPath.parse(path);
        String name = normalizeExtension(ref.name());
        switch (name) {
            case "displayname", "name.formatted", "name" -> draft.displayName = CLEAR;
            case "employeenumber", "externalid" -> draft.employeeNumber = CLEAR;
            case "department" -> draft.department = CLEAR;
            case "roles" -> {
                if (ref.filterValue() != null) {
                    draft.roles = new ArrayList<>(draft.roles);
                    draft.roles.remove(ref.filterValue().toUpperCase(Locale.ROOT));
                } else {
                    List<String> names = normalizeRoles(roleNames(value));
                    if (names.isEmpty()) {
                        throw ScimException.invalidSyntax(
                                "A 'remove' on 'roles' needs a value or a 'value eq \"...\"' path filter.");
                    }
                    draft.roles = new ArrayList<>(draft.roles);
                    draft.roles.removeAll(names);
                }
            }
            case "emails", "emails.value", "username", "active" -> throw ScimException.invalidValue(
                    "'" + ref.name() + "' is required and cannot be removed.");
            default -> throw ScimException.invalidSyntax(
                    "Attribute '" + ref.name() + "' is not writable over SCIM.");
        }
    }

    // -------------------------------------------------------------- helpers

    private void verifyIfMatch(UserView user, String ifMatch) {
        if (!ScimResources.matchesVersion(ifMatch, version(user))) {
            throw ScimException.preconditionFailed(
                    "The resource has changed since the version supplied in If-Match.");
        }
    }

    private Object attribute(UserView user, String path) {
        return switch (path.toLowerCase(Locale.ROOT)) {
            case "id" -> user.id().toString();
            case "username" -> user.username();
            case "externalid", "employeenumber" -> user.employeeNumber();
            case "displayname", "name.formatted" -> user.displayName();
            case "emails", "emails.value" -> user.email();
            case "active" -> user.enabled();
            case "department" -> user.department();
            case "roles", "roles.value" -> roleNames(user.roles());
            default -> null;
        };
    }

    private static String requireEmail(Map<String, Object> body) {
        String fallback = null;
        for (Object item : ScimValues.asList(body.get("emails"))) {
            String candidate = emailValue(item);
            if (candidate == null || candidate.isBlank()) {
                continue;
            }
            if (Boolean.TRUE.equals(ScimValues.asMap(item).get("primary"))) {
                return requireValidEmail(candidate);
            }
            if (fallback == null) {
                fallback = candidate;
            }
        }
        if (fallback == null) {
            throw ScimException.invalidValue("An 'emails' entry with a value is required.");
        }
        return requireValidEmail(fallback);
    }

    private static String requireValidEmail(String email) {
        String trimmed = email.trim().toLowerCase(Locale.ROOT);
        if (!EMAIL.matcher(trimmed).matches()) {
            throw ScimException.invalidValue("'" + trimmed + "' is not a valid email address.");
        }
        return trimmed;
    }

    private static String emailValue(Object value) {
        if (value instanceof String string) {
            return string.trim();
        }
        if (value instanceof Map<?, ?> map) {
            return ScimValues.text(map.get("value"));
        }
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                String candidate = emailValue(item);
                if (candidate != null) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static String displayName(Map<String, Object> body) {
        if (body.containsKey("displayName")) {
            return ScimValues.text(body.get("displayName"));
        }
        return formattedName(ScimValues.asMap(body.get("name")));
    }

    private static String formattedName(Map<String, Object> name) {
        String formatted = ScimValues.text(name.get("formatted"));
        if (ScimValues.hasText(formatted)) {
            return formatted.trim();
        }
        String given = ScimValues.text(name.get("givenName"));
        String family = ScimValues.text(name.get("familyName"));
        String joined = ((given == null ? "" : given) + " " + (family == null ? "" : family)).trim();
        return joined.isBlank() ? null : joined;
    }

    private static String employeeNumber(Map<String, Object> body) {
        Map<String, Object> enterprise = ScimValues.asMap(body.get(ScimConstants.ENTERPRISE_USER_SCHEMA));
        String fromExtension = ScimValues.text(enterprise.get("employeeNumber"));
        if (ScimValues.hasText(fromExtension)) {
            return fromExtension.trim();
        }
        String externalId = ScimValues.text(body.get("externalId"));
        if (ScimValues.hasText(externalId)) {
            return externalId.trim();
        }
        return null;
    }

    private static String department(Map<String, Object> body) {
        Map<String, Object> enterprise = ScimValues.asMap(body.get(ScimConstants.ENTERPRISE_USER_SCHEMA));
        String department = ScimValues.text(enterprise.get("department"));
        return ScimValues.hasText(department) ? department.trim() : null;
    }

    private static String blankToClear(String value) {
        return value == null || value.isBlank() ? CLEAR : value.trim();
    }

    /** {@code urn:...:enterprise:2.0:User:department} and {@code department} name the same attribute. */
    private static String normalizeExtension(String name) {
        return name.startsWith(ENTERPRISE_PREFIX + ":")
                ? name.substring(ENTERPRISE_PREFIX.length() + 1)
                : name;
    }

    private static List<String> roleNames(List<UserView.RoleView> roles) {
        return roles.stream().map(UserView.RoleView::name).sorted().toList();
    }

    private static List<String> roleNames(Object value) {
        List<String> names = new ArrayList<>();
        for (Object item : ScimValues.asList(value)) {
            if (item instanceof Map<?, ?> map) {
                Object name = map.get("value") != null ? map.get("value") : map.get("display");
                if (ScimValues.hasText(name)) {
                    names.add(String.valueOf(name).trim());
                }
            } else if (ScimValues.hasText(item)) {
                names.add(String.valueOf(item).trim());
            }
        }
        return names;
    }

    private static List<String> normalizeRoles(List<String> roles) {
        LinkedHashSet<String> normalized = new LinkedHashSet<>();
        for (String role : roles) {
            if (role != null && !role.isBlank()) {
                normalized.add(role.trim().toUpperCase(Locale.ROOT));
            }
        }
        return normalized.stream().sorted().toList();
    }

    private static List<String> merge(List<String> left, List<String> right) {
        List<String> merged = new ArrayList<>(left);
        merged.addAll(right);
        return merged;
    }

    private static String randomPassword() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Mutable working copy so a PATCH's operations are applied atomically before persisting. */
    private static final class Draft {

        private final String username;
        private String email;
        private String displayName;
        private String employeeNumber;
        private String department;
        private boolean enabled;
        private List<String> roles;

        private Draft(String username, String email, String displayName, String employeeNumber,
                      String department, boolean enabled, List<String> roles) {
            this.username = username;
            this.email = email;
            this.displayName = displayName;
            this.employeeNumber = employeeNumber;
            this.department = department;
            this.enabled = enabled;
            this.roles = roles;
        }

        static Draft of(UserView user) {
            return new Draft(user.username(), user.email(), user.displayName(), user.employeeNumber(),
                    user.department(), user.enabled(), new ArrayList<>(roleNames(user.roles())));
        }
    }
}
