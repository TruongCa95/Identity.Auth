package com.identity.auth.infrastructure.persistence.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.OrgUnitTypeEntity;

@Repository
public interface SpringDataOrgUnitTypeRepository extends JpaRepository<OrgUnitTypeEntity, String> {
    List<OrgUnitTypeEntity> findByTenantIdAndIsDeletedFalseOrderByDisplayOrderAscNameAsc(String tenantId);
    Optional<OrgUnitTypeEntity> findByTenantIdAndCode(String tenantId, String code);
}
