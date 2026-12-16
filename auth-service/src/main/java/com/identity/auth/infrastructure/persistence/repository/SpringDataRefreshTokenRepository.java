package com.identity.auth.infrastructure.persistence.repository;

import java.time.Instant;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.RefreshTokenEntity;

@Repository
public interface SpringDataRefreshTokenRepository extends JpaRepository<RefreshTokenEntity, String> {

    Optional<RefreshTokenEntity> findByTokenHash(String tokenHash);

    /** Conditional update: affects one row only if the token is still active (the rotation lock). */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshTokenEntity r SET r.isRevoked = true, r.revokedAt = :now, r.replacedByHash = :replacedByHash "
            + "WHERE r.id = :id AND r.isRevoked = false")
    int revokeIfActive(@Param("id") String id, @Param("replacedByHash") String replacedByHash, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshTokenEntity r SET r.isRevoked = true, r.revokedAt = :now "
            + "WHERE r.familyId = :familyId AND r.isRevoked = false")
    int revokeByFamilyId(@Param("familyId") String familyId, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshTokenEntity r SET r.isRevoked = true, r.revokedAt = :now "
            + "WHERE r.userId = :userId AND r.isRevoked = false")
    int revokeByUserId(@Param("userId") String userId, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshTokenEntity r SET r.isRevoked = true, r.revokedAt = :now "
            + "WHERE r.userId = :userId AND r.familyId <> :keepFamilyId AND r.isRevoked = false")
    int revokeByUserIdExceptFamily(@Param("userId") String userId, @Param("keepFamilyId") String keepFamilyId, @Param("now") Instant now);
}
