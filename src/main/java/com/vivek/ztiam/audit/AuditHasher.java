package com.vivek.ztiam.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Hash chain primitives for the audit trail.
 *
 * <p>Each event hash covers the previous event hash plus every stored field, so editing,
 * inserting into the middle, or deleting an event breaks verification at that point.
 */
final class AuditHasher {

    /** Previous-hash value for the first event in the chain. */
    static final String GENESIS = "0".repeat(64);

    private static final char FIELD_SEPARATOR = '\u001f';

    private AuditHasher() {
    }

    static String hash(String prevHash, long seq, long occurredAtMillis, String actor, String action,
                       String targetType, String targetId, String outcome, String details) {
        StringBuilder canonical = new StringBuilder(256)
                .append(prevHash).append(FIELD_SEPARATOR)
                .append(seq).append(FIELD_SEPARATOR)
                .append(occurredAtMillis).append(FIELD_SEPARATOR)
                .append(actor).append(FIELD_SEPARATOR)
                .append(action).append(FIELD_SEPARATOR)
                .append(targetType).append(FIELD_SEPARATOR)
                .append(targetId).append(FIELD_SEPARATOR)
                .append(outcome).append(FIELD_SEPARATOR)
                .append(details);
        return sha256Hex(canonical.toString());
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JVM", e);
        }
    }
}
