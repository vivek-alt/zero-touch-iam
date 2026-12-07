package com.vivek.ztiam.config;

import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Seeds a working baseline on first boot ("init basics for everyone"):
 * a bootstrap admin account. Idempotent — skips when the admin already exists.
 */
@Component
public class BootstrapDataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapDataInitializer.class);
    private static final String DEFAULT_PASSWORD = "admin123";

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final ZtIamProperties properties;

    public BootstrapDataInitializer(UserRepository users, PasswordEncoder passwordEncoder, ZtIamProperties properties) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        String username = properties.admin().username();
        if (users.existsByUsername(username)) {
            log.info("Bootstrap admin '{}' already exists; skipping seed.", username);
            return;
        }
        String password = properties.admin().password();
        if (password == null || password.isBlank() || DEFAULT_PASSWORD.equals(password)) {
            log.warn("Using default admin password. Set ZT_IAM_ADMIN_PASSWORD for any non-demo deployment.");
        }
        User admin = new User();
        admin.setUsername(username);
        admin.setEmail(properties.admin().email());
        admin.setDisplayName("Administrator");
        admin.setEnabled(true);
        admin.setPasswordHash(passwordEncoder.encode(password));
        users.save(admin);
        log.info("Seeded bootstrap admin user '{}' ({})", username, admin.getEmail());
    }
}
