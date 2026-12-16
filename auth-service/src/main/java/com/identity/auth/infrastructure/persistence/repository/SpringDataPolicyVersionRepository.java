package com.identity.auth.infrastructure.persistence.repository;

import java.time.Instant;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import com.identity.auth.infrastructure.persistence.entity.PolicyVersionEntity;

@Repository
public interface SpringDataPolicyVersionRepository extends JpaRepository<PolicyVersionEntity, String> {

    /**
     * Version + 1 for one tenant, creating the row at 1. A single atomic statement: concurrent changes each get their
     * own increment, and the row lock is held until the surrounding transaction ends.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(value = "INSERT INTO AuthorizationPolicyVersions (TenantId, Version, UpdatedAt) VALUES (:tenantId, 1, :now) "
            + "ON DUPLICATE KEY UPDATE Version = Version + 1, UpdatedAt = :now", nativeQuery = true)
    int increment(@Param("tenantId") String tenantId, @Param("now") Instant now);

    /** Version + 1 for every tenant that has a row (a catalog change can alter decisions everywhere). */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(value = "UPDATE AuthorizationPolicyVersions SET Version = Version + 1, UpdatedAt = :now", nativeQuery = true)
    int incrementExisting(@Param("now") Instant now);

    /** Version 1 for every tenant that has no row yet. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(value = "INSERT INTO AuthorizationPolicyVersions (TenantId, Version, UpdatedAt) "
            + "SELECT t.Id, 1, :now FROM tenants t "
            + "WHERE NOT EXISTS (SELECT 1 FROM AuthorizationPolicyVersions v WHERE v.TenantId = t.Id)", nativeQuery = true)
    int insertMissing(@Param("now") Instant now);

    /**
     * Creates the tenant's row at version 0 if it is missing (a no-op otherwise), so it can be locked. Does not clear
     * the persistence context: it runs before the administrator's entities are loaded and edited.
     */
    @Modifying(flushAutomatically = true)
    @Query(value = "INSERT INTO AuthorizationPolicyVersions (TenantId, Version, UpdatedAt) VALUES (:tenantId, 0, :now) "
            + "ON DUPLICATE KEY UPDATE TenantId = TenantId", nativeQuery = true)
    int ensure(@Param("tenantId") String tenantId, @Param("now") Instant now);

    /** The version, with the row locked until the transaction ends: concurrent administrators queue here. */
    @Query(value = "SELECT Version FROM AuthorizationPolicyVersions WHERE TenantId = :tenantId FOR UPDATE", nativeQuery = true)
    long lockedVersion(@Param("tenantId") String tenantId);

    /** The current version, read in the caller's transaction (0 when the tenant has never changed). */
    @Query(value = "SELECT COALESCE((SELECT Version FROM AuthorizationPolicyVersions WHERE TenantId = :tenantId), 0)",
            nativeQuery = true)
    long currentVersion(@Param("tenantId") String tenantId);
}
