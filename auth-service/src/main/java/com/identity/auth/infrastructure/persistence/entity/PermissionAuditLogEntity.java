package com.identity.auth.infrastructure.persistence.entity;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * One change to roles, grants or role assignments. Written in the same transaction as the change and its policy
 * version increment, so neither exists without the other. Codes and ids only: never names, e-mail addresses,
 * passwords or request bodies. Never updated or deleted by the application (append-only).
 */
@Entity
@Table(name = "PermissionAuditLogs")
public class PermissionAuditLogEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    @Column(name = "ActorUserId", length = 36)
    private String actorUserId;

    @Column(name = "Action", nullable = false, length = 50)
    private String action;

    @Column(name = "TargetType", nullable = false, length = 20)
    private String targetType;

    @Column(name = "TargetId", length = 36)
    private String targetId;

    @Column(name = "Details", length = 4000)
    private String details;

    @Column(name = "PolicyVersion", nullable = false)
    private long policyVersion;

    @Column(name = "CreatedAt", nullable = false)
    private Instant createdAt;

    protected PermissionAuditLogEntity() {
    }

    public PermissionAuditLogEntity(String id, String tenantId, String actorUserId, String action, String targetType,
                                    String targetId, String details, long policyVersion) {
        this.id = id;
        this.tenantId = tenantId;
        this.actorUserId = actorUserId;
        this.action = action;
        this.targetType = targetType;
        this.targetId = targetId;
        this.details = details == null || details.length() <= 4000 ? details : details.substring(0, 4000);
        this.policyVersion = policyVersion;
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public String getTenantId() { return tenantId; }
    public String getActorUserId() { return actorUserId; }
    public String getAction() { return action; }
    public String getTargetType() { return targetType; }
    public String getTargetId() { return targetId; }
    public String getDetails() { return details; }
    public long getPolicyVersion() { return policyVersion; }
    public Instant getCreatedAt() { return createdAt; }
}
