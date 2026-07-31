package com.identity.auth.domain.model;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

public class UserAccount {
    private final String username;
    private final String passwordHash;
    private final String role;
    private final String email;
    private final String tenantId;
    private final Set<String> permissions;

    public UserAccount(String username, String passwordHash, String role) {
        this(username, passwordHash, role, null, null, Collections.emptySet());
    }

    public UserAccount(String username, String passwordHash, String role, String email) {
        this(username, passwordHash, role, email, null, Collections.emptySet());
    }

    public UserAccount(String username, String passwordHash, String role, String email, String tenantId) {
        this(username, passwordHash, role, email, tenantId, Collections.emptySet());
    }

    public UserAccount(String username, String passwordHash, String role, String email, String tenantId, Set<String> permissions) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.role = role;
        this.email = email;
        this.tenantId = tenantId;
        this.permissions = permissions != null ? new HashSet<>(permissions) : Collections.emptySet();
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getRole() {
        return role;
    }

    public String getEmail() {
        return email;
    }

    public String getTenantId() {
        return tenantId;
    }

    public Set<String> getPermissions() {
        return Collections.unmodifiableSet(permissions);
    }
}
