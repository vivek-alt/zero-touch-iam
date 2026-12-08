package com.vivek.ztiam.federation;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FederatedIdentityRepository extends JpaRepository<FederatedIdentity, UUID> {

    Optional<FederatedIdentity> findByIssuerAndSubject(String issuer, String subject);

    Optional<FederatedIdentity> findByUserId(UUID userId);
}
