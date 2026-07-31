package com.identity.auth.domain.model;

import java.time.Instant;
import java.util.UUID;

public class RefreshToken {
    public enum TokenStatus {
        ACTIVE,
        USED,
        REVOKED
    }

    private final String token;
    private final String username;
    private final String tenantId;
    private final String familyId;
    private final Instant expiryDate;
    private TokenStatus status;

    public RefreshToken(String username, String tenantId, Instant expiryDate) {
        this(UUID.randomUUID().toString(), username, tenantId, UUID.randomUUID().toString(), expiryDate, TokenStatus.ACTIVE);
    }

    public RefreshToken(String token, String username, String tenantId, String familyId, Instant expiryDate, TokenStatus status) {
        this.token = token;
        this.username = username;
        this.tenantId = tenantId;
        this.familyId = familyId;
        this.expiryDate = expiryDate;
        this.status = status;
    }

    public String getToken() {
        return token;
    }

    public String getUsername() {
        return username;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getFamilyId() {
        return familyId;
    }

    public Instant getExpiryDate() {
        return expiryDate;
    }

    public TokenStatus getStatus() {
        return status;
    }

    public void setStatus(TokenStatus status) {
        this.status = status;
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiryDate);
    }

    public boolean isActive() {
        return status == TokenStatus.ACTIVE && !isExpired();
    }
}
