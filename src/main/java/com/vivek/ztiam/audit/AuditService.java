package com.vivek.ztiam.audit;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes to and verifies the append-only audit trail.
 *
 * <p>Every event stores the hash of its predecessor ({@code prev_hash}) and its own hash,
 * forming a tamper-evident chain. Sequence numbers are assigned inside a JVM-level lock so
 * concurrent writers cannot fork the chain.
 */
@Service
public class AuditService {

    private final AuditRepository repository;
    private final Object appendLock = new Object();

    public AuditService(AuditRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public AuditEventView append(String action, String targetType, String targetId, String outcome,
                                 Map<String, ?> details) {
        return appendAs(currentActor(), action, targetType, targetId, outcome, details);
    }

    /**
     * Applies an attributed event (for example {@code hris} or {@code system}) without relying on
     * the security context, which machine-driven changes do not have.
     */
    @Transactional
    public AuditEventView appendAs(String actor, String action, String targetType, String targetId,
                                   String outcome, Map<String, ?> details) {
        String detailsJson = AuditDetails.json(details);
        synchronized (appendLock) {
            AuditEvent previous = repository.findTopByOrderBySeqDesc().orElse(null);
            long seq = previous == null ? 1L : previous.getSeq() + 1;
            String prevHash = previous == null ? AuditHasher.GENESIS : previous.getHash();
            AuditEvent event = AuditEvent.create(
                    seq,
                    System.currentTimeMillis(),
                    actor,
                    action,
                    targetType,
                    targetId,
                    outcome,
                    detailsJson,
                    prevHash);
            // Flush so the sequence/gap is real before the surrounding transaction continues.
            return AuditEventView.from(repository.saveAndFlush(event));
        }
    }

    @Transactional
    public AuditEventView appendAs(String actor, String action, String targetType, String targetId,
                                   Map<String, ?> details) {
        return appendAs(actor, action, targetType, targetId, "SUCCESS", details);
    }

    @Transactional
    public AuditEventView append(String action, String targetType, String targetId, Map<String, ?> details) {
        return append(action, targetType, targetId, "SUCCESS", details);
    }

    /**
     * Recomputes the whole chain from the stored columns, returning the first sequence number
     * that does not verify. Reads are deliberately routed around the persistence context.
     */
    @Transactional(readOnly = true)
    public ChainVerification verify() {
        String expectedPrevHash = AuditHasher.GENESIS;
        long checked = 0;
        for (Object[] row : repository.findRawChain()) {
            checked++;
            long seq = ((Number) row[0]).longValue();
            long occurredAtMillis = ((Number) row[1]).longValue();
            String actor = (String) row[2];
            String action = (String) row[3];
            String targetType = (String) row[4];
            String targetId = (String) row[5];
            String outcome = (String) row[6];
            String details = (String) row[7];
            String prevHash = (String) row[8];
            String storedHash = (String) row[9];

            String recomputed = AuditHasher.hash(prevHash, seq, occurredAtMillis, actor, action, targetType,
                    targetId, outcome, details);
            if (!expectedPrevHash.equals(prevHash) || !storedHash.equals(recomputed)) {
                return new ChainVerification(false, checked, seq);
            }
            expectedPrevHash = storedHash;
        }
        return new ChainVerification(true, checked, null);
    }

    @Transactional(readOnly = true)
    public Page<AuditEventView> recent(String action, Pageable pageable) {
        Page<AuditEvent> page = action == null || action.isBlank()
                ? repository.findAllByOrderBySeqDesc(pageable)
                : repository.findByActionOrderBySeqDesc(action, pageable);
        return page.map(AuditEventView::from);
    }

    @Transactional(readOnly = true)
    public long count() {
        return repository.count();
    }

    /**
     * Most recent events involving the caller (as actor or as the targeted user), newest first.
     * Callers must pass the authenticated username, never one from the request body.
     */
    @Transactional(readOnly = true)
    public List<AuditEventView> ownActivity(String username, int limit) {
        Pageable pageable = PageRequest.of(0, Math.clamp(limit, 1, 100));
        return repository.findOwn(username, pageable).stream().map(AuditEventView::from).toList();
    }

    private static String currentActor() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return "system";
        }
        return authentication.getName();
    }

    /**
     * Audit event as exposed over the API.
     */
    public record AuditEventView(UUID id, long seq, java.time.Instant occurredAt, String actor, String action,
                                 String targetType, String targetId, String outcome, String details,
                                 String prevHash, String hash) {

        static AuditEventView from(AuditEvent event) {
            return new AuditEventView(event.getId(), event.getSeq(), event.getOccurredAt(), event.getActor(),
                    event.getAction(), event.getTargetType(), event.getTargetId(), event.getOutcome(),
                    event.getDetails(), event.getPrevHash(), event.getHash());
        }
    }

    /**
     * Result of walking the chain.
     */
    public record ChainVerification(boolean valid, long eventsChecked, Long brokenAtSequence) {
    }
}
