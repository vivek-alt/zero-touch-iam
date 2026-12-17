package com.vivek.ztiam.webhook;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface WebhookSubscriptionRepository extends JpaRepository<WebhookSubscription, UUID> {

    List<WebhookSubscription> findAllByOrderByCreatedAtAsc();

    List<WebhookSubscription> findByActiveTrueOrderByCreatedAtAsc();

    Optional<WebhookSubscription> findById(UUID id);
}
