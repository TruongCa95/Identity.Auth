package com.identity.auth.infrastructure.persistence.repository;

import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface SpringDataPermissionRepository extends JpaRepository<PermissionEntity, String> {
    List<PermissionEntity> findByIsDeletedFalse();
}
