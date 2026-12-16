package com.identity.auth.infrastructure.persistence.repository;

import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SpringDataUserCredentialRepository extends JpaRepository<UserAccountEntity, String> {
    Optional<UserAccountEntity> findByTenantIdAndUsername(String tenantId, String username);
    boolean existsByTenantIdAndUsername(String tenantId, String username);
    /** Another account of the tenant (deleted ones included: the unique key covers them) already uses this e-mail. */
    boolean existsByTenantIdAndEmailAndIdNot(String tenantId, String email, String id);
    List<UserAccountEntity> findByTenantIdAndIsDeletedFalse(String tenantId);
}
