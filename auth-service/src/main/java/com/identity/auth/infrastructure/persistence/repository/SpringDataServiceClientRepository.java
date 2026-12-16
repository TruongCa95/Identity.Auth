package com.identity.auth.infrastructure.persistence.repository;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.ServiceClientEntity;

@Repository
public interface SpringDataServiceClientRepository extends JpaRepository<ServiceClientEntity, String> {
    Optional<ServiceClientEntity> findByClientId(String clientId);
}
