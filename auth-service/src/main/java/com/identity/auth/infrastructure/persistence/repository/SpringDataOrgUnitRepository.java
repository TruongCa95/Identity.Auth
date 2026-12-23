package com.identity.auth.infrastructure.persistence.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.OrgUnitEntity;

@Repository
public interface SpringDataOrgUnitRepository extends JpaRepository<OrgUnitEntity, String> {
    List<OrgUnitEntity> findByTenantIdAndIsDeletedFalseOrderByCode(String tenantId);
    Optional<OrgUnitEntity> findByTenantIdAndCode(String tenantId, String code);
}
