package com.identity.auth.infrastructure.persistence.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.UserUnitRoleEntity;

@Repository
public interface SpringDataUserUnitRoleRepository extends JpaRepository<UserUnitRoleEntity, UserUnitRoleEntity.Key> {
    List<UserUnitRoleEntity> findByUserId(String userId);
}
