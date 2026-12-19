package com.vivek.ztiam.directory;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.group.DirectoryGroup;
import com.vivek.ztiam.group.GroupRepository;
import com.vivek.ztiam.role.Role;
import com.vivek.ztiam.role.RoleRepository;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import com.vivek.ztiam.web.ConflictException;
import com.vivek.ztiam.web.InvalidRequestException;
import com.vivek.ztiam.web.PagedResponse;
import com.vivek.ztiam.web.ResourceNotFoundException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Directory operations: users, roles and groups. Every state change is written to the
 * append-only audit trail in the same transaction, so the trail can never disagree with
 * the directory.
 */
@Service
public class DirectoryService {

    private static final int MAX_PAGE_SIZE = 200;
    private static final String DEFAULT_ROLE = "USER";

    private final UserRepository users;
    private final RoleRepository roles;
    private final GroupRepository groups;
    private final PasswordEncoder passwordEncoder;
    private final AuditService audit;

    public DirectoryService(UserRepository users, RoleRepository roles, GroupRepository groups,
                            PasswordEncoder passwordEncoder, AuditService audit) {
        this.users = users;
        this.roles = roles;
        this.groups = groups;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
    }

    // ---------------------------------------------------------------- users

    @Transactional(readOnly = true)
    public PagedResponse<UserView> listUsers(String query, int page, int size) {
        Pageable pageable = PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, MAX_PAGE_SIZE),
                Sort.by(Sort.Direction.ASC, "username"));
        Page<User> result = query == null || query.isBlank()
                ? users.findAll(pageable)
                : users.findByUsernameContainingIgnoreCaseOrEmailContainingIgnoreCase(
                        query.trim(), query.trim(), pageable);
        return PagedResponse.from(result, this::toView);
    }

    @Transactional(readOnly = true)
    public UserView getUser(UUID id) {
        return toView(requireUser(id));
    }

    @Transactional(readOnly = true)
    public UserView getUserByUsername(String username) {
        return toView(requireUserByUsername(username));
    }

    /**
     * Self-service profile edit: only the account's own display name and email can change here.
     * Duplicate emails are rejected like an admin edit; every change is audited with the user as
     * the actor and target.
     */
    @Transactional
    public UserView updateOwnProfile(String username, SelfProfileRequest request) {
        User user = requireUserByUsername(username);
        Map<String, Object> changes = new LinkedHashMap<>();

        if (request.email() != null) {
            String email = request.email().trim().toLowerCase(Locale.ROOT);
            if (email.isEmpty()) {
                throw new InvalidRequestException("Invalid email", "email must not be blank.");
            }
            if (!email.equalsIgnoreCase(user.getEmail())) {
                if (users.existsByEmailIgnoreCase(email)) {
                    throw new ConflictException("Email already exists",
                            "A user with email '" + email + "' already exists.");
                }
                user.setEmail(email);
                changes.put("email", email);
            }
        }
        if (request.displayName() != null) {
            String displayName = blankToNull(request.displayName());
            if (!Objects.equals(displayName, user.getDisplayName())) {
                user.setDisplayName(displayName);
                changes.put("displayName", displayName == null ? "" : displayName);
            }
        }
        if (!changes.isEmpty()) {
            audit.append(AuditActions.PROFILE_UPDATE, "user", user.getUsername(),
                    Map.of("changed", changes.keySet()));
        }
        return toView(users.save(user));
    }

    /**
     * Self-service password change. The current password is verified against the stored hash and
     * reusing it is refused; the new hash uses the configured encoder (Argon2id).
     */
    @Transactional
    public void changeOwnPassword(String username, ChangePasswordRequest request) {
        User user = requireUserByUsername(username);
        if (!passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new InvalidRequestException("Invalid current password", "The current password does not match.");
        }
        if (request.currentPassword().equals(request.newPassword())) {
            throw new InvalidRequestException("Password unchanged",
                    "The new password must differ from the current password.");
        }
        user.setPasswordHash(passwordEncoder.encode(request.newPassword()));
        users.save(user);
        audit.append(AuditActions.PASSWORD_CHANGE, "user", user.getUsername(), Map.of());
    }

    private User requireUserByUsername(String username) {
        return users.findByUsername(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found",
                        "No user named '" + username + "' exists."));
    }

    /**
     * Every user as a view, ordered by username. Used by the SCIM server, which filters in memory
     * because SCIM filters are arbitrary attribute expressions rather than fixed query methods.
     */
    @Transactional(readOnly = true)
    public List<UserView> listAllUsers() {
        return users.findAll(Sort.by(Sort.Direction.ASC, "username")).stream()
                .map(this::toView)
                .toList();
    }

    @Transactional
    public UserView createUser(CreateUserRequest request) {
        String username = request.username().trim();
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        if (users.existsByUsername(username)) {
            throw new ConflictException("Username already exists", "A user named '" + username + "' already exists.");
        }
        if (users.existsByEmailIgnoreCase(email)) {
            throw new ConflictException("Email already exists", "A user with email '" + email + "' already exists.");
        }
        String employeeNumber = blankToNull(request.employeeNumber());
        if (employeeNumber != null && users.findByEmployeeNumber(employeeNumber).isPresent()) {
            throw new ConflictException("Employee number already exists",
                    "A user with employee number '" + employeeNumber + "' already exists.");
        }

        User user = new User();
        user.setUsername(username);
        user.setEmail(email);
        user.setDisplayName(blankToNull(request.displayName()));
        user.setEmployeeNumber(employeeNumber);
        user.setDepartment(blankToNull(request.department()));
        user.setEnabled(true);
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRoles(resolveRoles(request.roles(), List.of(DEFAULT_ROLE)));

        User saved = users.save(user);
        audit.append(AuditActions.USER_CREATE, "user", saved.getUsername(),
                Map.of("email", saved.getEmail(), "roles", roleNames(saved)));
        return toView(saved);
    }

    @Transactional
    public UserView updateUser(UUID id, UpdateUserRequest request) {
        User user = requireUser(id);
        Map<String, Object> changes = new LinkedHashMap<>();

        if (request.email() != null) {
            String email = request.email().trim().toLowerCase(Locale.ROOT);
            if (!email.equalsIgnoreCase(user.getEmail())) {
                if (users.existsByEmailIgnoreCase(email)) {
                    throw new ConflictException("Email already exists", "A user with email '" + email + "' already exists.");
                }
                user.setEmail(email);
                changes.put("email", email);
            }
        }
        if (request.displayName() != null && !Objects.equals(request.displayName(), user.getDisplayName())) {
            String displayName = blankToNull(request.displayName());
            user.setDisplayName(displayName);
            changes.put("displayName", displayName == null ? "" : displayName);
        }
        if (request.employeeNumber() != null) {
            String employeeNumber = blankToNull(request.employeeNumber());
            if (!Objects.equals(employeeNumber, user.getEmployeeNumber())) {
                if (employeeNumber != null && users.findByEmployeeNumber(employeeNumber).isPresent()) {
                    throw new ConflictException("Employee number already exists",
                            "A user with employee number '" + employeeNumber + "' already exists.");
                }
                user.setEmployeeNumber(employeeNumber);
                changes.put("employeeNumber", employeeNumber == null ? "" : employeeNumber);
            }
        }
        if (request.department() != null) {
            String department = blankToNull(request.department());
            if (!Objects.equals(department, user.getDepartment())) {
                user.setDepartment(department);
                changes.put("department", department == null ? "" : department);
            }
        }
        if (request.password() != null) {
            user.setPasswordHash(passwordEncoder.encode(request.password()));
            audit.append(AuditActions.USER_PASSWORD_RESET, "user", user.getUsername(), Map.of());
        }
        if (request.enabled() != null && request.enabled() != user.isEnabled()) {
            user.setEnabled(request.enabled());
            audit.append(request.enabled() ? AuditActions.USER_ENABLE : AuditActions.USER_DISABLE,
                    "user", user.getUsername(), Map.of());
        }
        if (!changes.isEmpty()) {
            audit.append(AuditActions.USER_UPDATE, "user", user.getUsername(), Map.of("changed", changes.keySet()));
        }
        return toView(users.save(user));
    }

    /**
     * Hard delete. For the SOC2-critical "revoke immediately, keep the record" behaviour use
     * {@code PATCH {"enabled": false}} instead (soft deprovision).
     */
    @Transactional
    public void deleteUser(UUID id) {
        User user = requireUser(id);
        audit.append(AuditActions.USER_DELETE, "user", user.getUsername(), Map.of("email", user.getEmail()));
        users.delete(user);
    }

    @Transactional
    public UserView setUserRoles(UUID id, SetRolesRequest request) {
        User user = requireUser(id);
        Set<Role> before = new LinkedHashSet<>(user.getRoles());
        user.setRoles(resolveRoles(request.roles(), List.of(DEFAULT_ROLE)));
        if (!roleNamesOf(before).equals(roleNames(user))) {
            audit.append(AuditActions.USER_ROLES_UPDATE, "user", user.getUsername(), Map.of(
                    "before", roleNamesOf(before),
                    "after", roleNames(user)));
        }
        return toView(users.save(user));
    }

    // ---------------------------------------------------------------- roles

    @Transactional(readOnly = true)
    public List<UserView.RoleView> listRoles() {
        return roles.findAll().stream()
                .sorted(java.util.Comparator.comparing(Role::getName))
                .map(UserView.RoleView::from)
                .toList();
    }

    @Transactional
    public UserView.RoleView createRole(CreateRoleRequest request) {
        String name = Role.normalize(request.name());
        if (roles.existsByNameIgnoreCase(name)) {
            throw new ConflictException("Role already exists", "A role named '" + name + "' already exists.");
        }
        Role role = roles.save(new Role(name, blankToNull(request.description()), false));
        audit.append(AuditActions.ROLE_CREATE, "role", role.getName(), Map.of());
        return UserView.RoleView.from(role);
    }

    // --------------------------------------------------------------- groups

    @Transactional(readOnly = true)
    public List<GroupView> listGroups() {
        return groups.findAllByOrderByNameAsc().stream().map(this::toView).toList();
    }

    @Transactional(readOnly = true)
    public GroupView getGroup(UUID id) {
        return toView(requireGroup(id));
    }

    @Transactional
    public GroupView createGroup(CreateGroupRequest request) {
        String name = request.name().trim();
        if (groups.existsByNameIgnoreCase(name)) {
            throw new ConflictException("Group name already exists", "A group named '" + name + "' already exists.");
        }
        DirectoryGroup group = groups.save(new DirectoryGroup(name, blankToNull(request.description())));
        audit.append(AuditActions.GROUP_CREATE, "group", group.getName(), Map.of());
        return toView(group);
    }

    @Transactional
    public GroupView addGroupMember(UUID groupId, UUID userId) {
        DirectoryGroup group = requireGroup(groupId);
        User user = requireUser(userId);
        if (group.addMember(user)) {
            audit.append(AuditActions.GROUP_MEMBER_ADD, "group", group.getName(),
                    Map.of("member", user.getUsername()));
        }
        return toView(groups.save(group));
    }

    @Transactional
    public GroupView removeGroupMember(UUID groupId, UUID userId) {
        DirectoryGroup group = requireGroup(groupId);
        User user = requireUser(userId);
        if (group.removeMember(user)) {
            audit.append(AuditActions.GROUP_MEMBER_REMOVE, "group", group.getName(),
                    Map.of("member", user.getUsername()));
        }
        return toView(groups.save(group));
    }

    // -------------------------------------------------------------- helpers

    private User requireUser(UUID id) {
        return users.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found", "No user with id " + id + "."));
    }

    private DirectoryGroup requireGroup(UUID id) {
        return groups.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Group not found", "No group with id " + id + "."));
    }

    private Set<Role> resolveRoles(List<String> requested, List<String> fallback) {
        List<String> names = requested == null || requested.isEmpty() ? fallback : requested;
        Set<Role> resolved = new LinkedHashSet<>();
        for (String name : names) {
            String normalized = Role.normalize(name);
            resolved.add(roles.findByNameIgnoreCase(normalized)
                    .orElseThrow(() -> new InvalidRequestException("Unknown role",
                            "Role '" + normalized + "' does not exist.")));
        }
        return resolved;
    }

    private UserView toView(User user) {
        return new UserView(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getDisplayName(),
                user.getEmployeeNumber(),
                user.getDepartment(),
                user.isEnabled(),
                user.getRoles().stream()
                        .sorted(java.util.Comparator.comparing(Role::getName))
                        .map(UserView.RoleView::from)
                        .toList(),
                user.getCreatedAt(),
                user.getUpdatedAt());
    }

    private GroupView toView(DirectoryGroup group) {
        List<GroupView.MemberView> members = new ArrayList<>(group.getMembers().stream()
                .sorted(java.util.Comparator.comparing(User::getUsername))
                .map(member -> new GroupView.MemberView(member.getId(), member.getUsername(), member.getDisplayName()))
                .toList());
        return new GroupView(group.getId(), group.getName(), group.getDescription(), members,
                members.size(), group.getCreatedAt());
    }

    private static List<String> roleNames(User user) {
        return roleNamesOf(user.getRoles());
    }

    private static List<String> roleNamesOf(Set<Role> roles) {
        return roles.stream().map(Role::getName).sorted().toList();
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
