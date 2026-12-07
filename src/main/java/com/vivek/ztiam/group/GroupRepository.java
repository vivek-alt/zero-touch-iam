package com.vivek.ztiam.group;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface GroupRepository extends JpaRepository<DirectoryGroup, UUID> {

    Optional<DirectoryGroup> findByNameIgnoreCase(String name);

    boolean existsByNameIgnoreCase(String name);

    List<DirectoryGroup> findAllByOrderByNameAsc();
}
