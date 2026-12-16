package com.identity.auth.domain.model;

/**
 * A user account. Accounts belong to exactly one tenant (D4); {@code id} is unique across all tenants and is the
 * access token's {@code sub}. The username is unique only within the tenant and is for display. What the user may
 * do is never part of the account or its tokens: it is read from the permission matrix on every decision.
 */
public class UserAccount {
    private final String id;
    private final String username;
    private final String passwordHash;
    private final String email;
    private final String tenantId;

    public UserAccount(String id, String username, String passwordHash, String email, String tenantId) {
        this.id = id;
        this.username = username;
        this.passwordHash = passwordHash;
        this.email = email;
        this.tenantId = tenantId;
    }

    public String getId() {
        return id;
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getEmail() {
        return email;
    }

    public String getTenantId() {
        return tenantId;
    }
}
