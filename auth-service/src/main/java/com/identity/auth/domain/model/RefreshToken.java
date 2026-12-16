package com.identity.auth.domain.model;

import java.time.Instant;
import java.util.UUID;

/**
 * One refresh token of a session. A session (the {@code familyId}, also the access token's {@code sid}) is a chain
 * of refresh tokens: each refresh revokes the presented token and issues the next one. Presenting a revoked token
 * again means it was copied, so the whole session is revoked.
 * <p>
 * The secret value exists only at issue time ({@link Issued}); the database holds its hash.
 */
public class RefreshToken {

    private final String id;
    private final String userId;
    private final String tenantId;
    private final String familyId;
    private final Instant expiresAt;
    private final boolean revoked;

    public RefreshToken(String id, String userId, String tenantId, String familyId, Instant expiresAt, boolean revoked) {
        this.id = id;
        this.userId = userId;
        this.tenantId = tenantId;
        this.familyId = familyId;
        this.expiresAt = expiresAt;
        this.revoked = revoked;
    }

    /** A freshly issued token: the record to store, its secret (for the cookie) and the secret's hash. */
    public record Issued(RefreshToken token, String secret, String hash) {
    }

    /** Starts a new session (a new family). */
    public static Issued issueNewSession(String userId, String tenantId, Instant expiresAt) {
        return issueInFamily(userId, tenantId, UUID.randomUUID().toString(), expiresAt);
    }

    /** The next token of an existing session. */
    public static Issued issueInFamily(String userId, String tenantId, String familyId, Instant expiresAt) {
        String secret = OpaqueToken.generate();
        RefreshToken token = new RefreshToken(UUID.randomUUID().toString(), userId, tenantId, familyId, expiresAt, false);
        return new Issued(token, secret, OpaqueToken.hash(secret));
    }

    public String getId() {
        return id;
    }

    public String getUserId() {
        return userId;
    }

    public String getTenantId() {
        return tenantId;
    }

    /** The session id. */
    public String getFamilyId() {
        return familyId;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isRevoked() {
        return revoked;
    }

    public boolean isExpired() {
        return !Instant.now().isBefore(expiresAt);
    }
}
