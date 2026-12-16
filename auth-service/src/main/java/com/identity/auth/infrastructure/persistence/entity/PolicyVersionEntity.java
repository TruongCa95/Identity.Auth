package com.identity.auth.infrastructure.persistence.entity;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * A tenant's authorization policy version. Changed only through {@code PolicyVersionService}, always in the same
 * transaction as the change it stands for. Read-only here: no setters.
 */
@Entity
@Table(name = "AuthorizationPolicyVersions")
public class PolicyVersionEntity {

    @Id
    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    @Column(name = "Version", nullable = false)
    private long version;

    @Column(name = "UpdatedAt", nullable = false)
    private Instant updatedAt;

    protected PolicyVersionEntity() {
    }

    public String getTenantId() {
        return tenantId;
    }

    public long getVersion() {
        return version;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
