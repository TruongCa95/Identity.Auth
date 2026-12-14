package com.identity.auth.infrastructure.persistence.repository;

import com.identity.auth.infrastructure.persistence.entity.PasswordResetTokenEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;

@Repository
public interface SpringDataPasswordResetTokenRepository extends JpaRepository<PasswordResetTokenEntity, String> {

    @Query("SELECT t FROM PasswordResetTokenEntity t " +
           "WHERE t.userId = :userId AND t.isUsed = false AND t.expiresAt > :now " +
           "ORDER BY t.createdAt DESC LIMIT 1")
    Optional<PasswordResetTokenEntity> findLatestActiveByUserId(
            @Param("userId") String userId,
            @Param("now") Instant now);
}
