package com.vivek.ztiam.config;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.role.Role;
import com.vivek.ztiam.role.RoleRepository;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Seeds a working baseline on first boot ("init basics for everyone"):
 * the system roles and a bootstrap admin account. Idempotent — safe on every restart.
 */
@Component
public class BootstrapDataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapDataInitializer.class);
    private static final String DEFAULT_PASSWORD = "admin123";
    private static final String ADMIN_ROLE = "ADMIN";
    private static final String USER_ROLE = "USER";

    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder passwordEncoder;
    private final ZtIamProperties properties;
    private final AuditService audit;

    public BootstrapDataInitializer(UserRepository users, RoleRepository roles, PasswordEncoder passwordEncoder,
                                    ZtIamProperties properties, AuditService audit) {
        this.users = users;
        this.roles = roles;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
        this.audit = audit;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        Role adminRole = ensureRole(ADMIN_ROLE, "Full administrative access");
        Role userRole = ensureRole(USER_ROLE, "Baseline access for every employee");
        if (properties.birthright() != null) {
            properties.birthright().forEach((department, roleNames) -> {
                for (String roleName : roleNames) {
                    ensureRole(Role.normalize(roleName), "Birthright access for " + department);
                }
            });
        }

        String username = properties.admin().username();
        User existing = users.findByUsername(username).orElse(null);
        if (existing != null) {
            if (existing.getRoles().isEmpty()) {
                existing.setRoles(new LinkedHashSet<>(List.of(adminRole, userRole)));
                users.save(existing);
                log.info("Assigned baseline roles to existing bootstrap admin '{}'.", username);
            } else {
                log.info("Bootstrap admin '{}' already exists; skipping seed.", username);
            }
            return;
        }

        String password = properties.admin().password();
        if (password == null || password.isBlank()) {
            password = DEFAULT_PASSWORD;
        }
        if (DEFAULT_PASSWORD.equals(password)) {
            log.warn("Using default admin password. Set ZT_IAM_ADMIN_PASSWORD for any non-demo deployment.");
        }
        User admin = new User();
        admin.setUsername(username);
        admin.setEmail(properties.admin().email());
        admin.setDisplayName("Administrator");
        admin.setEnabled(true);
        admin.setPasswordHash(passwordEncoder.encode(password));
        admin.setRoles(new LinkedHashSet<>(List.of(adminRole, userRole)));
        users.save(admin);

        audit.append(AuditActions.BOOTSTRAP_SEED, "user", username,
                Map.of("roles", List.of(ADMIN_ROLE, USER_ROLE), "email", admin.getEmail()));
        log.info("Seeded bootstrap admin user '{}' ({}) with roles {}", username, admin.getEmail(),
                List.of(ADMIN_ROLE, USER_ROLE));
    }

    private Role ensureRole(String name, String description) {
        return roles.findByNameIgnoreCase(name)
                .orElseGet(() -> roles.save(new Role(name, description, true)));
    }
}
