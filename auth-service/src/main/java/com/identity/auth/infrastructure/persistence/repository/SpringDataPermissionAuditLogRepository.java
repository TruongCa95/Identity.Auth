package com.identity.auth.infrastructure.persistence.repository;

import java.util.List;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.PermissionAuditLogEntity;

@Repository
public interface SpringDataPermissionAuditLogRepository extends JpaRepository<PermissionAuditLogEntity, String> {

    List<PermissionAuditLogEntity> findByTenantIdOrderByCreatedAtDesc(String tenantId, Pageable page);

    List<PermissionAuditLogEntity> findByTenantId(String tenantId);
}
