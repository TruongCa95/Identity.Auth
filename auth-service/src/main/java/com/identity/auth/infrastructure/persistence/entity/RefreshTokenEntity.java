package com.identity.auth.infrastructure.persistence.entity;

import com.identity.auth.domain.model.RefreshToken.TokenStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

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

    @Column(name = "IsRevoked", nullable = false)
    private boolean isRevoked = false;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    public RefreshTokenEntity() {
    }

    public RefreshTokenEntity(String id, String userId, String tokenHash, String familyId, Instant expiresAt,
            boolean isRevoked) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.expiresAt = expiresAt;
        this.isRevoked = isRevoked;
        this.isDeleted = false;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public void setTokenHash(String tokenHash) {
        this.tokenHash = tokenHash;
    }

    public String getFamilyId() {
        return familyId;
    }

    public void setFamilyId(String familyId) {
        this.familyId = familyId;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public void setRevokedAt(Instant revokedAt) {
        this.revokedAt = revokedAt;
    }

    public boolean isRevoked() {
        return isRevoked;
    }

    public void setRevoked(boolean revoked) {
        isRevoked = revoked;
    }

    public boolean isDeleted() {
        return isDeleted;
    }

    public void setDeleted(boolean deleted) {
        isDeleted = deleted;
    }

    public TokenStatus getStatus() {
        if (isRevoked)
            return TokenStatus.REVOKED;
        if (Instant.now().isAfter(expiresAt))
            return TokenStatus.REVOKED;
        return TokenStatus.ACTIVE;
    }
}
