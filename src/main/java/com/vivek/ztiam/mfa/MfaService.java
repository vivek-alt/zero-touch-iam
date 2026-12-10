package com.vivek.ztiam.mfa;

import com.vivek.ztiam.audit.AuditActions;
import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import com.vivek.ztiam.web.ConflictException;
import com.vivek.ztiam.web.InvalidRequestException;
import com.vivek.ztiam.web.ResourceNotFoundException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * TOTP second-factor lifecycle: enrol, confirm, verify at login, self-remove, admin reset.
 *
 * <p>An enrolment only gates logins once confirmed, and an accepted code can never be replayed:
 * its time step is stored and subsequent verifications must use a later step.</p>
 */
@Service
public class MfaService {

    private final TotpCredentialRepository credentials;
    private final UserRepository users;
    private final SecretCipher cipher;
    private final MfaProperties properties;
    private final AuditService audit;
    private final Clock clock;

    public MfaService(TotpCredentialRepository credentials, UserRepository users, SecretCipher cipher,
                      MfaProperties properties, AuditService audit, Clock clock) {
        this.credentials = credentials;
        this.users = users;
        this.cipher = cipher;
        this.properties = properties;
        this.audit = audit;
        this.clock = clock;
    }

    /** Secret plus the {@code otpauth://} URI an authenticator app imports. */
    public record Enrolment(String secret, String otpauthUri) {
    }

    public record Status(boolean enrolled, boolean confirmed, Instant updatedAt) {
    }

    @Transactional
    public Enrolment beginEnrolment(String username) {
        User user = requireUser(username);
        TotpCredential existing = credentials.findById(user.getId()).orElse(null);
        if (existing != null && existing.isConfirmed()) {
            throw new ConflictException("TOTP already enabled",
                    "TOTP is already enabled for this account; remove it before enrolling again.");
        }
        String secret = Totp.generateSecret();
        if (existing == null) {
            credentials.save(new TotpCredential(user.getId(), cipher.encrypt(secret)));
        } else {
            existing.setSecretCiphertext(cipher.encrypt(secret));
            existing.setConfirmed(false);
            existing.setLastUsedStep(null);
            existing.clearFailures();
            credentials.save(existing);
        }
        return new Enrolment(secret, otpauthUri(username, secret));
    }

    @Transactional
    public Status confirm(String username, String code) {
        User user = requireUser(username);
        TotpCredential credential = require(user.getId());
        if (credential.isConfirmed()) {
            throw new ConflictException("TOTP already enabled", "TOTP is already confirmed for this account.");
        }
        Long step = matchStep(credential, code);
        if (step == null) {
            credential.recordFailure();
            credentials.save(credential);
            throw new InvalidRequestException("Invalid code",
                    "That code is not valid right now; check the device clock and try again.");
        }
        credential.setConfirmed(true);
        credential.setLastUsedStep(step);
        credential.clearFailures();
        credentials.save(credential);
        audit.append(AuditActions.MFA_TOTP_ENROLLED, "user", user.getUsername(), Map.of("factor", "TOTP"));
        return status(user.getUsername());
    }

    /** Verifies a login code; records and audits failures. Returns false for a bad or replayed code. */
    @Transactional
    public boolean verify(String username, String code) {
        User user = users.findByUsernameIgnoreCase(username).orElse(null);
        if (user == null) {
            return false;
        }
        TotpCredential credential = credentials.findById(user.getId()).orElse(null);
        if (credential == null || !credential.isConfirmed()) {
            return false;
        }
        Long step = matchStep(credential, code);
        if (step == null || (credential.getLastUsedStep() != null && step <= credential.getLastUsedStep())) {
            credential.recordFailure();
            credentials.save(credential);
            audit.append(AuditActions.MFA_TOTP_FAILED, "user", user.getUsername(), Map.of());
            return false;
        }
        credential.setLastUsedStep(step);
        credential.clearFailures();
        credentials.save(credential);
        audit.append(AuditActions.MFA_TOTP_VERIFIED, "user", user.getUsername(), Map.of("factor", "TOTP"));
        return true;
    }

    /** Removes the factor after proving possession; accepts any code in the drift window. */
    @Transactional
    public void remove(String username, String code) {
        User user = requireUser(username);
        TotpCredential credential = require(user.getId());
        if (!credential.isConfirmed() || matchStep(credential, code) == null) {
            throw new InvalidRequestException("Invalid code",
                    "A current TOTP code is required to remove the second factor.");
        }
        credentials.delete(credential);
        audit.append(AuditActions.MFA_TOTP_REMOVED, "user", user.getUsername(), Map.of("factor", "TOTP"));
    }

    @Transactional
    public void reset(UUID userId) {
        User user = users.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found", "No user with id " + userId + "."));
        credentials.findById(userId).ifPresent(credentials::delete);
        audit.append(AuditActions.MFA_RESET, "user", user.getUsername(), Map.of());
    }

    @Transactional(readOnly = true)
    public Status status(String username) {
        User user = requireUser(username);
        return status(user);
    }

    @Transactional(readOnly = true)
    public boolean isConfirmed(String username) {
        return users.findByUsernameIgnoreCase(username)
                .flatMap(user -> credentials.findById(user.getId()))
                .map(TotpCredential::isConfirmed)
                .orElse(false);
    }

    // -------------------------------------------------------------- helpers

    private Status status(User user) {
        TotpCredential credential = credentials.findById(user.getId()).orElse(null);
        return new Status(credential != null, credential != null && credential.isConfirmed(),
                credential == null ? null : credential.getUpdatedAt());
    }

    private Long matchStep(TotpCredential credential, String code) {
        if (code == null || code.isBlank()) {
            return null;
        }
        String secret = cipher.decrypt(credential.getSecretCiphertext());
        long current = Totp.step(clock.instant(), properties.period());
        for (int offset = -properties.window(); offset <= properties.window(); offset++) {
            long step = current + offset;
            if (Totp.matches(Totp.code(secret, step, properties.digits()), code)) {
                return step;
            }
        }
        return null;
    }

    private TotpCredential require(UUID userId) {
        return credentials.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("No TOTP enrolment",
                        "This account has no TOTP enrolment."));
    }

    private User requireUser(String username) {
        return users.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found",
                        "No user named '" + username + "'."));
    }

    private String otpauthUri(String username, String secret) {
        String label = encode(properties.issuer()) + ":" + encode(username);
        return "otpauth://totp/" + label
                + "?secret=" + secret
                + "&issuer=" + encode(properties.issuer())
                + "&algorithm=SHA1&digits=" + properties.digits()
                + "&period=" + properties.period();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
