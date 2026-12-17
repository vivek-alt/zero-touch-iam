package com.vivek.ztiam.lifecycle;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.role.Role;
import com.vivek.ztiam.role.RoleRepository;
import com.vivek.ztiam.config.ZtIamProperties;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Applies HRIS events to the directory: joiners get an account plus birthright access, movers have
 * their entitlements recomputed (stale access is removed), and leavers are disabled immediately.
 *
 * <p>Application is idempotent: replaying a feed re-delivers events but performs no change, so a
 * connector can safely retry at-least-once.
 */
@Service
public class LifecycleService {

    private static final Logger log = LoggerFactory.getLogger(LifecycleService.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String HR_ACTOR = "hris";

    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder passwordEncoder;
    private final HrConnector hrConnector;
    private final ZtIamProperties properties;
    private final ApplicationEventPublisher events;

    public LifecycleService(UserRepository users, RoleRepository roles, PasswordEncoder passwordEncoder,
                            HrConnector hrConnector, ZtIamProperties properties,
                            ApplicationEventPublisher events) {
        this.users = users;
        this.roles = roles;
        this.passwordEncoder = passwordEncoder;
        this.hrConnector = hrConnector;
        this.properties = properties;
        this.events = events;
    }

    @Transactional
    public LifecycleRunSummary sync() {
        List<HrEvent> feed = hrConnector.fetchEvents();
        int hired = 0;
        int moved = 0;
        int terminated = 0;
        int skipped = 0;
        for (HrEvent event : feed) {
            switch (applyEvent(event)) {
                case HIRED -> hired++;
                case MOVED -> moved++;
                case TERMINATED -> terminated++;
                case SKIPPED -> skipped++;
            }
        }
        log.info("HR sync applied {} event(s): {} hired, {} moved, {} terminated, {} skipped",
                feed.size(), hired, moved, terminated, skipped);
        return new LifecycleRunSummary(hired, moved, terminated, skipped, feed.size());
    }

    /**
     * Applies a single event in its own transaction. The scenario runner paces events through this
     * entry point so each step commits (and is observable) before the next one starts.
     */
    @Transactional
    public Outcome applyEvent(HrEvent event) {
        return switch (event.type()) {
            case HIRE -> hire(event);
            case MOVE -> move(event);
            case TERMINATION -> terminate(event);
        };
    }

    private Outcome hire(HrEvent event) {
        if (users.findByEmployeeNumber(event.employeeNumber()).isPresent()
                || users.existsByUsername(event.username())) {
            return Outcome.SKIPPED;
        }
        Set<Role> birthright = birthrightRoles(event.department());

        User user = new User();
        user.setUsername(event.username());
        user.setEmail(event.email());
        user.setDisplayName(event.displayName());
        user.setEmployeeNumber(event.employeeNumber());
        user.setDepartment(event.department());
        user.setEnabled(true);
        // No human knows this secret: HR-provisioned accounts are activated via account recovery.
        user.setPasswordHash(passwordEncoder.encode(randomPassword()));
        user.setRoles(birthright);
        users.save(user);

        events.publishEvent(new UserLifecycleEvent(HR_ACTOR, AuditActions.HR_HIRE, user.getUsername(),
                Map.of(
                        "employeeNumber", event.employeeNumber(),
                        "department", event.department(),
                        "roles", roleNames(birthright))));
        return Outcome.HIRED;
    }

    private Outcome move(HrEvent event) {
        User user = users.findByEmployeeNumber(event.employeeNumber()).orElse(null);
        if (user == null || !user.isEnabled()) {
            return Outcome.SKIPPED;
        }
        Map<String, Object> details = new LinkedHashMap<>();
        List<String> before = roleNames(user.getRoles());
        Set<Role> desired = birthrightRoles(event.department());

        if (Objects.equals(user.getDepartment(), event.department())
                && before.equals(roleNames(desired))) {
            return Outcome.SKIPPED;
        }

        details.put("employeeNumber", event.employeeNumber());
        details.put("fromDepartment", user.getDepartment());
        details.put("toDepartment", event.department());
        details.put("rolesBefore", before);
        details.put("rolesAfter", roleNames(desired));

        user.setDepartment(event.department());
        user.setDisplayName(event.displayName());
        user.setRoles(desired);
        users.save(user);

        events.publishEvent(new UserLifecycleEvent(HR_ACTOR, AuditActions.HR_MOVE, user.getUsername(), details));
        return Outcome.MOVED;
    }

    private Outcome terminate(HrEvent event) {
        User user = users.findByEmployeeNumber(event.employeeNumber()).orElse(null);
        if (user == null) {
            return Outcome.SKIPPED;
        }
        if (!user.isEnabled() && user.getRoles().isEmpty()) {
            return Outcome.SKIPPED;
        }
        List<String> revoked = roleNames(user.getRoles());

        user.setEnabled(false);
        user.setRoles(new LinkedHashSet<>());
        users.save(user);

        events.publishEvent(new UserLifecycleEvent(HR_ACTOR, AuditActions.HR_TERMINATION, user.getUsername(),
                Map.of("employeeNumber", event.employeeNumber(), "revokedRoles", revoked)));
        return Outcome.TERMINATED;
    }

    /**
     * Department → role mapping from configuration, falling back to the default set.
     */
    private Set<Role> birthrightRoles(String department) {
        Map<String, List<String>> configured = properties.birthright() == null ? Map.of() : properties.birthright();
        List<String> names = configured.getOrDefault(department, configured.getOrDefault("default", List.of("USER")));
        Set<Role> resolved = new LinkedHashSet<>();
        for (String name : names) {
            String normalized = Role.normalize(name);
            resolved.add(roles.findByNameIgnoreCase(normalized)
                    .orElseThrow(() -> new IllegalStateException(
                            "Birthright role '" + normalized + "' is not provisioned; restart to seed it from configuration.")));
        }
        return resolved;
    }

    private static String randomPassword() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static List<String> roleNames(Set<Role> roles) {
        return roles.stream().map(Role::getName).sorted().toList();
    }

    public enum Outcome {
        HIRED, MOVED, TERMINATED, SKIPPED
    }
}
