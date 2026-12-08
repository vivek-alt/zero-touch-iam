package com.vivek.ztiam.federation;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.config.ZtIamProperties;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.SetRolesRequest;
import com.vivek.ztiam.directory.UpdateUserRequest;
import com.vivek.ztiam.directory.UserView;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Just-in-time provisioning from an OIDC assertion: the third zero-touch trigger alongside HRIS
 * events and SCIM.
 *
 * <p>On the first login from an issuer the account is created (or an existing account with the
 * same verified email is linked); afterwards each login reconciles profile attributes and the roles
 * federation owns. The directory stays authoritative: a disabled local account cannot log in even
 * if the IdP still authenticates it.</p>
 */
@Service
public class JitProvisioningService {

    private static final Logger log = LoggerFactory.getLogger(JitProvisioningService.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    private static final int MAX_USERNAME_LENGTH = 50;

    private final DirectoryService directory;
    private final UserRepository users;
    private final FederatedIdentityRepository links;
    private final FederationProperties properties;
    private final ZtIamProperties ztIam;
    private final AuditService audit;

    public JitProvisioningService(DirectoryService directory, UserRepository users,
                                  FederatedIdentityRepository links, FederationProperties properties,
                                  ZtIamProperties ztIam, AuditService audit) {
        this.directory = directory;
        this.users = users;
        this.links = links;
        this.properties = properties;
        this.ztIam = ztIam;
        this.audit = audit;
    }

    /** Result handed back to Spring Security so the session carries local authorities. */
    public record Outcome(UUID userId, String username, List<GrantedAuthority> authorities,
                          boolean provisioned) {
    }

    @Transactional
    public Outcome provision(String registrationId, FederatedClaims claims) {
        String actor = "sso:" + registrationId;
        // Directory writes resolve their actor from the security context; attribute them to the
        // IdP registration rather than letting them look anonymous.
        return attributed(actor, () -> doProvision(actor, claims));
    }

    private Outcome doProvision(String actor, FederatedClaims claims) {
        String issuer = requireText(claims.issuer(), "issuer");
        String subject = requireText(claims.subject(), "subject");
        String email = normalizeEmail(claims);
        if (properties.requireVerifiedEmail() && !claims.emailVerified()) {
            throw new FederatedLoginException(
                    "The identity provider did not verify the email address; refusing to provision.");
        }

        Optional<FederatedIdentity> existing = links.findByIssuerAndSubject(issuer, subject);
        if (existing.isPresent()) {
            FederatedIdentity identity = existing.get();
            UserView user = directory.getUser(identity.getUserId());
            ensureEnabled(user);
            identity.touch();
            links.save(identity);
            return reconcile(identity, user, claims, actor, false);
        }

        Optional<User> byEmail = users.findByEmailIgnoreCase(email);
        if (byEmail.isPresent()) {
            UserView user = directory.getUser(byEmail.get().getId());
            ensureEnabled(user);
            FederatedIdentity identity = links.save(new FederatedIdentity(issuer, subject, user.id()));
            audit.appendAs(actor, AuditActions.SSO_LINK, "user", user.username(), Map.of(
                    "issuer", issuer, "subject", subject, "email", email));
            log.info("Linked federated identity {}#{} to existing account '{}'", issuer, subject, user.username());
            return reconcile(identity, user, claims, actor, false);
        }

        UserView created = createAccount(claims, email);
        FederatedIdentity identity = links.save(new FederatedIdentity(issuer, subject, created.id()));
        audit.appendAs(actor, AuditActions.SSO_JIT_PROVISION, "user", created.username(), Map.of(
                "issuer", issuer,
                "subject", subject,
                "email", email,
                "department", nullToEmpty(created.department()),
                "roles", roleNames(created)));
        log.info("JIT-provisioned '{}' from {}#{}", created.username(), issuer, subject);
        return reconcile(identity, created, claims, actor, true);
    }

    private Outcome reconcile(FederatedIdentity identity, UserView user, FederatedClaims claims,
                              String actor, boolean justProvisioned) {
        String displayName = blankToNull(claims.displayName());
        String department = blankToNull(claims.department());
        String employeeNumber = blankToNull(claims.employeeNumber());

        UserView current = user;
        if (!Objects.equals(displayName, user.displayName())
                || !Objects.equals(department, user.department())
                || !Objects.equals(employeeNumber, user.employeeNumber())) {
            current = directory.updateUser(user.id(), new UpdateUserRequest(
                    null, displayName, employeeNumber, department, null, null));
        }

        Set<String> managedNow = derivedRoles(department, claims.groups());
        if (properties.syncRolesOnLogin() || justProvisioned) {
            Set<String> currentRoles = new TreeSet<>(roleNames(current));
            Set<String> previousManaged = identity.managedRoleSet();
            Set<String> desired = new TreeSet<>(currentRoles);
            desired.removeAll(previousManaged);
            desired.addAll(managedNow);
            if (desired.isEmpty()) {
                // Never strip every role: fall back to the current set, then the default role.
                desired.addAll(currentRoles);
            }
            if (desired.isEmpty()) {
                desired.add(properties.defaultRole());
            }
            if (!desired.equals(currentRoles)) {
                current = directory.setUserRoles(user.id(), new SetRolesRequest(List.copyOf(desired)));
            }
            identity.setManagedRoles(managedNow);
            links.save(identity);
        }

        audit.appendAs(actor, AuditActions.SSO_LOGIN, "user", current.username(), Map.of(
                "issuer", identity.getIssuer(),
                "provisioned", justProvisioned,
                "roles", roleNames(current)));
        return new Outcome(current.id(), current.username(),
                current.roles().stream()
                        .map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role.name()))
                        .toList(),
                justProvisioned);
    }

    private UserView createAccount(FederatedClaims claims, String email) {
        Set<String> roles = derivedRoles(blankToNull(claims.department()), claims.groups());
        return directory.createUser(new CreateUserRequest(
                uniqueUsername(claims, email),
                email,
                blankToNull(claims.displayName()),
                blankToNull(claims.employeeNumber()),
                blankToNull(claims.department()),
                randomPassword(),
                List.copyOf(roles)));
    }

    /**
     * Roles federation owns: the birthright roles for the department (same map the HRIS engine
     * uses), the default role, and any roles mapped from IdP groups. Roles that do not exist in the
     * directory are skipped with a warning instead of failing the login.
     */
    private Set<String> derivedRoles(String department, List<String> groups) {
        Set<String> known = new TreeSet<>();
        directory.listRoles().forEach(role -> known.add(role.name()));

        Set<String> desired = new TreeSet<>();
        desired.add(properties.defaultRole().toUpperCase(Locale.ROOT));
        for (String role : birthrightRoles(department)) {
            desired.add(role.toUpperCase(Locale.ROOT));
        }
        if (groups != null) {
            for (String group : groups) {
                String mapped = mappedRole(group);
                if (mapped != null) {
                    desired.add(mapped.toUpperCase(Locale.ROOT));
                }
            }
        }
        desired.removeIf(role -> {
            if (known.contains(role)) {
                return false;
            }
            log.warn("Federation references role '{}' which does not exist in the directory; skipping it.", role);
            return true;
        });
        return desired;
    }

    private List<String> birthrightRoles(String department) {
        Map<String, List<String>> birthright = ztIam.birthright();
        if (birthright == null || birthright.isEmpty()) {
            return List.of();
        }
        if (department != null) {
            for (Map.Entry<String, List<String>> entry : birthright.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(department)) {
                    return entry.getValue();
                }
            }
        }
        return birthright.getOrDefault("default", List.of());
    }

    private String mappedRole(String group) {
        if (group == null || group.isBlank()) {
            return null;
        }
        Map<String, String> mappings = properties.groupRoleMappings();
        String direct = mappings.get(group);
        if (direct != null) {
            return direct;
        }
        for (Map.Entry<String, String> entry : mappings.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(group)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private String uniqueUsername(FederatedClaims claims, String email) {
        String base = blankToNull(claims.username());
        if (base == null) {
            base = email.substring(0, email.indexOf('@'));
        }
        String normalized = base.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9._-]", ".")
                .replaceAll("\\.{2,}", ".")
                .replaceAll("^\\.+|\\.+$", "");
        if (normalized.length() < 3) {
            normalized = "user." + normalized;
        }
        if (normalized.length() > MAX_USERNAME_LENGTH) {
            normalized = normalized.substring(0, MAX_USERNAME_LENGTH);
        }
        String candidate = normalized;
        int suffix = 1;
        while (users.findByUsernameIgnoreCase(candidate).isPresent()) {
            candidate = normalized + "." + (++suffix);
            if (suffix > 100) {
                throw new FederatedLoginException("Could not derive a unique username for '" + base + "'.");
            }
        }
        return candidate;
    }

    private static void ensureEnabled(UserView user) {
        if (!user.enabled()) {
            throw new FederatedLoginException(
                    "Account '" + user.username() + "' is disabled. An administrator must re-enable it.");
        }
    }

    private static String requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new FederatedLoginException("The OIDC assertion has no '" + name + "' claim.");
        }
        return value.trim();
    }

    private static String normalizeEmail(FederatedClaims claims) {
        String email = requireText(claims.email(), "email").toLowerCase(Locale.ROOT);
        if (!EMAIL.matcher(email).matches()) {
            throw new FederatedLoginException("The OIDC assertion contains an invalid email address.");
        }
        return email;
    }

    private static String randomPassword() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static List<String> roleNames(UserView user) {
        return user.roles().stream().map(UserView.RoleView::name).sorted().toList();
    }

    /** Runs directory writes under an {@code sso:<registration>} actor for the audit trail. */
    private <T> T attributed(String actor, Supplier<T> action) {
        SecurityContext previous = SecurityContextHolder.getContext();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                actor, "federated", List.of(new SimpleGrantedAuthority("ROLE_SSO"))));
        SecurityContextHolder.setContext(context);
        try {
            return action.get();
        } finally {
            SecurityContextHolder.setContext(previous);
        }
    }
}