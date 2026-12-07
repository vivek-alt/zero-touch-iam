package com.vivek.ztiam.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/**
 * A single append-only audit record.
 *
 * <p>There are deliberately no setters: once written, an event is immutable in the domain
 * model, and its hash links it to the event before it (see {@link AuditService}).
 */
@Entity
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    private UUID id;

    @Column(name = "seq", nullable = false, unique = true)
    private long seq;

    @Column(name = "occurred_at_ms", nullable = false)
    private long occurredAtMillis;

    @Column(nullable = false)
    private String actor;

    @Column(nullable = false, length = 64)
    private String action;

    @Column(name = "target_type", length = 64)
    private String targetType;

    @Column(name = "target_id")
    private String targetId;

    @Column(nullable = false, length = 16)
    private String outcome;

    @Column(length = 2000)
    private String details;

    @Column(name = "prev_hash", nullable = false, length = 64)
    private String prevHash;

    @Column(nullable = false, length = 64)
    private String hash;

    protected AuditEvent() {
        // for JPA
    }

    static AuditEvent create(long seq, long occurredAtMillis, String actor, String action, String targetType,
                             String targetId, String outcome, String details, String prevHash) {
        AuditEvent event = new AuditEvent();
        event.id = UUID.randomUUID();
        event.seq = seq;
        event.occurredAtMillis = occurredAtMillis;
        event.actor = actor;
        event.action = action;
        event.targetType = targetType;
        event.targetId = targetId;
        event.outcome = outcome;
        event.details = details;
        event.prevHash = prevHash;
        event.hash = AuditHasher.hash(prevHash, seq, occurredAtMillis, actor, action, targetType, targetId, outcome, details);
        return event;
    }

    /**
     * Recomputes the hash of the stored fields; used by tests and integrity tooling.
     */
    boolean hasExpectedHash() {
        return hash.equals(AuditHasher.hash(prevHash, seq, occurredAtMillis, actor, action, targetType,
                targetId, outcome, details));
    }

    public UUID getId() {
        return id;
    }

    public long getSeq() {
        return seq;
    }

    public Instant getOccurredAt() {
        return Instant.ofEpochMilli(occurredAtMillis);
    }

    public long getOccurredAtMillis() {
        return occurredAtMillis;
    }

    public String getActor() {
        return actor;
    }

    public String getAction() {
        return action;
    }

    public String getTargetType() {
        return targetType;
    }

    public String getTargetId() {
        return targetId;
    }

    public String getOutcome() {
        return outcome;
    }

    public String getDetails() {
        return details;
    }

    public String getPrevHash() {
        return prevHash;
    }

    public String getHash() {
        return hash;
    }
}
