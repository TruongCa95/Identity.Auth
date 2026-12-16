package com.identity.auth.infrastructure.persistence.entity;

import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** A service allowed to obtain service tokens with {@code client_credentials}. Its secret is stored as BCrypt. */
@Entity
@Table(name = "ServiceClients")
public class ServiceClientEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "ClientId", nullable = false, length = 100, unique = true)
    private String clientId;

    @Column(name = "SecretHash", nullable = false, length = 255)
    private String secretHash;

    /** Space-separated scopes the client may request. */
    @Column(name = "AllowedScopes", nullable = false, length = 1000)
    private String allowedScopes;

    @Column(name = "IsEnabled", nullable = false)
    private boolean enabled = true;

    @Column(name = "Description", length = 500)
    private String description;

    @Column(name = "CreatedAt", nullable = false)
    private Instant createdAt;

    @Column(name = "UpdatedAt")
    private Instant updatedAt;

    protected ServiceClientEntity() {
    }

    public ServiceClientEntity(String id, String clientId, String secretHash, String allowedScopes, String description) {
        this.id = id;
        this.clientId = clientId;
        this.secretHash = secretHash;
        this.allowedScopes = allowedScopes;
        this.description = description;
        this.enabled = true;
        this.createdAt = Instant.now();
        this.updatedAt = this.createdAt;
    }

    public String getId() {
        return id;
    }

    public String getClientId() {
        return clientId;
    }

    public String getSecretHash() {
        return secretHash;
    }

    public Set<String> getAllowedScopes() {
        if (allowedScopes == null || allowedScopes.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(allowedScopes.trim().split("\\s+")).collect(Collectors.toUnmodifiableSet());
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        this.updatedAt = Instant.now();
    }

    public String getDescription() {
        return description;
    }
}
