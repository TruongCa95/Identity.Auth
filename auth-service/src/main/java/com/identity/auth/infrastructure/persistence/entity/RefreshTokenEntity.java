package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** A refresh token row. {@code TokenHash} is the SHA-256 of the secret; the secret itself is never stored. */
@Entity
@Table(name = "RefreshTokens")
public class RefreshTokenEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "UserId", nullable = false, length = 36)
    private String userId;

    @Column(name = "TokenHash", nullable = false, length = 512, unique = true)
    private String tokenHash;

    @Column(name = "FamilyId", nullable = false, length = 36)
    private String familyId;

    @Column(name = "ExpiresAt", nullable = false)
    private Instant expiresAt;

    @Column(name = "RevokedAt")
    private Instant revokedAt;

    @Column(name = "ReplacedByHash", length = 512)
    private String replacedByHash;

    @Column(name = "IsRevoked", nullable = false)
    private boolean isRevoked = false;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    public RefreshTokenEntity() {
    }

    public RefreshTokenEntity(String id, String userId, String tokenHash, String familyId, Instant expiresAt) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.expiresAt = expiresAt;
    }

    public String getId() {
        return id;
    }

    public String getUserId() {
        return userId;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public String getFamilyId() {
        return familyId;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public String getReplacedByHash() {
        return replacedByHash;
    }

    public boolean isRevoked() {
        return isRevoked;
    }

    public boolean isDeleted() {
        return isDeleted;
    }
}
