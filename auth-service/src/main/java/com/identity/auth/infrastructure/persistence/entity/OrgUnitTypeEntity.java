package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

/**
 * A kind of organization unit of a tenant (center, department, ...). Defined by the tenant: nothing in the code depends
 * on a type code; the type is only a label that helps people tell units apart.
 */
@Entity
@Table(name = "OrgUnitTypes", uniqueConstraints = @UniqueConstraint(name = "UK_OrgUnitTypes_Tenant_Code", columnNames = {"TenantId", "Code"}))
public class OrgUnitTypeEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    @Column(name = "Code", nullable = false, length = 30)
    private String code;

    @Column(name = "Name", nullable = false, length = 100)
    private String name;

    @Column(name = "DisplayOrder", nullable = false)
    private int displayOrder;

    @Column(name = "CanOwnData", nullable = false)
    private boolean canOwnData = false;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    public OrgUnitTypeEntity() {
    }

    public OrgUnitTypeEntity(String id, String tenantId, String code, String name) {
        this.id = id;
        this.tenantId = tenantId;
        this.code = code;
        this.name = name;
    }

    public String getId() { return id; }
    public String getTenantId() { return tenantId; }
    public String getCode() { return code; }
    public void setCode(String code) { this.code = code; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public int getDisplayOrder() { return displayOrder; }
    public void setDisplayOrder(int displayOrder) { this.displayOrder = displayOrder; }
    public boolean isCanOwnData() { return canOwnData; }
    public void setCanOwnData(boolean canOwnData) { this.canOwnData = canOwnData; }
    public boolean isDeleted() { return isDeleted; }
    public void setDeleted(boolean deleted) { this.isDeleted = deleted; }
}
