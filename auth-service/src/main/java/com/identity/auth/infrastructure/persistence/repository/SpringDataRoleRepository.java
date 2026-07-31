package com.identity.auth.infrastructure.persistence.repository;

import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SpringDataRoleRepository extends JpaRepository<RoleEntity, String> {
    Optional<RoleEntity> findByTenantIdAndCode(String tenantId, String code);
    List<RoleEntity> findByTenantIdAndIsDeletedFalse(String tenantId);
}
