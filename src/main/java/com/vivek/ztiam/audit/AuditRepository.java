package com.vivek.ztiam.audit;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

/**
 * Append-only repository: only save and read operations are exposed (no delete/update API).
 */
public interface AuditRepository extends Repository<AuditEvent, UUID> {

    AuditEvent save(AuditEvent event);

    AuditEvent saveAndFlush(AuditEvent event);

    long count();

    Optional<AuditEvent> findTopByOrderBySeqDesc();

    List<AuditEvent> findAllByOrderBySeqAsc();

    /**
     * Raw read used by chain verification: it bypasses the JPA persistence context, so a row
     * edited behind the application's back is actually observed.
     */
    @Query(value = """
            SELECT seq, occurred_at_ms, actor, action, target_type, target_id, outcome, details, prev_hash, hash
            FROM audit_events
            ORDER BY seq ASC
            """, nativeQuery = true)
    List<Object[]> findRawChain();

    Page<AuditEvent> findAllByOrderBySeqDesc(Pageable pageable);

    Page<AuditEvent> findByActionOrderBySeqDesc(String action, Pageable pageable);

    /**
     * Events the subject is entitled to see about themselves: what they did and what was done to
     * their account (admin edits, resets, lifecycle changes).
     */
    @Query("""
            SELECT event FROM AuditEvent event
            WHERE event.actor = :username
               OR (event.targetType = 'user' AND event.targetId = :username)
            ORDER BY event.seq DESC
            """)
    List<AuditEvent> findOwn(@Param("username") String username, Pageable pageable);
}
