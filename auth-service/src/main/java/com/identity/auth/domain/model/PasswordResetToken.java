package com.identity.auth.domain.model;

import java.time.Instant;
import java.util.UUID;

/** A one-time password-reset code (stored hashed) for one user. */
public class PasswordResetToken {
    private final String id;
    private final String userId;
    private final String otpHash;
    private final Instant expiresAt;
    private boolean isUsed;
    private final Instant createdAt;

    public PasswordResetToken(String userId, String otpHash, Instant expiresAt) {
        this(UUID.randomUUID().toString(), userId, otpHash, expiresAt, false, Instant.now());
    }

    public PasswordResetToken(String id, String userId, String otpHash,
                              Instant expiresAt, boolean isUsed, Instant createdAt) {
        this.id = id;
        this.userId = userId;
        this.otpHash = otpHash;
        this.expiresAt = expiresAt;
        this.isUsed = isUsed;
        this.createdAt = createdAt;
    }

    public String getId() {
        return id;
    }

    public String getUserId() {
        return userId;
    }

    public String getOtpHash() {
        return otpHash;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isUsed() {
        return isUsed;
    }

    public void markAsUsed() {
        this.isUsed = true;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

    public boolean isActive() {
        return !isUsed && !isExpired();
    }
}
