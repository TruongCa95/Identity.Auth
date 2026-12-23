package com.identity.auth.infrastructure.persistence.entity;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

/**
 * A unit of a tenant's organization tree (HR extension, Phase 1): a center, a department, ... as the tenant defines
 * them. It is the scope a role can be assigned in: a role held in a unit also counts in every unit below it. The Auth
 * service owns the tree because it is an authorization scope; the business API references units by id, as it references
 * users. Only identity, place in the tree and status are kept here: business attributes live in the business API.
 */
@Entity
@Table(name = "OrgUnits", uniqueConstraints = @UniqueConstraint(name = "UK_OrgUnits_Tenant_Code", columnNames = {"TenantId", "Code"}))
public class OrgUnitEntity {

    public static final String ACTIVE = "ACTIVE";
    public static final String INACTIVE = "INACTIVE";

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    /** The unit above this one; null for a top-level unit. */
    @Column(name = "ParentId", length = 36)
    private String parentId;

    /** The tenant-defined kind of unit (a label); null when the tenant has not typed it. */
    @Column(name = "TypeId", length = 36)
    private String typeId;

    @Column(name = "Code", nullable = false, length = 30)
    private String code;

    @Column(name = "Name", nullable = false, length = 150)
    private String name;

    @Column(name = "Status", nullable = false, length = 20)
    private String status = ACTIVE;

    @Column(name = "CreatedAt", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "CreatedBy", length = 100)
    private String createdBy;

    @Column(name = "UpdatedAt")
    private LocalDateTime updatedAt;

    @Column(name = "UpdatedBy", length = 100)
    private String updatedBy;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    public OrgUnitEntity() {
    }

    public OrgUnitEntity(String id, String tenantId, String code, String name) {
        this.id = id;
        this.tenantId = tenantId;
        this.code = code;
        this.name = name;
    }

    public boolean isActive() {
        return ACTIVE.equals(status) && !isDeleted;
    }

    public String getId() { return id; }
    public String getTenantId() { return tenantId; }
    public String getParentId() { return parentId; }
    public void setParentId(String parentId) { this.parentId = parentId; }
    public String getTypeId() { return typeId; }
    public void setTypeId(String typeId) { this.typeId = typeId; }
    public String getCode() { return code; }
    public void setCode(String code) { this.code = code; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public LocalDateTime getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(LocalDateTime updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public boolean isDeleted() { return isDeleted; }
}
