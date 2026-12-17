package com.vivek.ztiam.webhook;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

interface WebhookDeliveryRepository extends JpaRepository<WebhookDelivery, UUID> {

    List<WebhookDelivery> findBySubscriptionIdOrderByCreatedAtDesc(UUID subscriptionId, Pageable pageable);

    Optional<WebhookDelivery> findByIdAndSubscriptionId(UUID id, UUID subscriptionId);

    List<WebhookDelivery> findByStatusAndNextAttemptAtLessThanEqualOrderByCreatedAtAsc(
            String status, Instant now, Pageable pageable);

    long countByStatus(String status);

    @Modifying
    @Query("delete from WebhookDelivery delivery where delivery.subscriptionId = :subscriptionId")
    int deleteBySubscriptionId(UUID subscriptionId);
}
