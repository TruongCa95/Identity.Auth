package com.identity.auth.infrastructure.persistence.repository;

import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import java.util.List;

@Repository
public interface SpringDataTenantRepository extends JpaRepository<TenantEntity, String> {
    @Query("SELECT t FROM TenantEntity t WHERE t.status = 'ACTIVE' AND t.isDeleted = false")
    List<TenantEntity> findActiveTenants();

    @Query("SELECT t FROM TenantEntity t WHERE t.isDeleted = false AND (:search IS NULL OR :search = '' OR LOWER(t.name) LIKE LOWER(CONCAT('%', :search, '%')) OR LOWER(t.slug) LIKE LOWER(CONCAT('%', :search, '%')))")
    Page<TenantEntity> searchTenants(String search, Pageable pageable);

    boolean existsBySlug(String slug);
}
