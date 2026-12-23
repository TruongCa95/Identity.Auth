package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * A permission code. Catalog codes (defined in code, synced at startup by {@code CatalogSynchronizer}) are active and
 * carry their module, kind and scope; every other code is inactive and grants nothing in the authorization context.
 */
@Entity
@Table(name = "Permissions")
public class PermissionEntity {

    public static final String KIND_ACCESS = "ACCESS";
    public static final String KIND_ACTION = "ACTION";
    public static final String SCOPE_TENANT = "TENANT";
    public static final String SCOPE_PLATFORM = "PLATFORM";

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "Code", nullable = false, length = 100, unique = true)
    private String code;

    @Column(name = "Resource", nullable = false, length = 100)
    private String resource;

    @Column(name = "Action", nullable = false, length = 100)
    private String action;

    @Column(name = "Description", length = 500)
    private String description;

    @Column(name = "ModuleCode", length = 50)
    private String moduleCode;

    /** ACCESS (opens a module) or ACTION; null for legacy codes. */
    @Column(name = "Kind", length = 10)
    private String kind;

    /** TENANT or PLATFORM; null for legacy codes. */
    @Column(name = "Scope", length = 10)
    private String scope;

    @Column(name = "IsDelegable", nullable = false)
    private boolean delegable;

    @Column(name = "IsHighRisk", nullable = false)
    private boolean highRisk;

    /** Synced from the catalog (HR extension): only these codes count when a role is held in one unit. */
    @Column(name = "IsUnitScopable", nullable = false)
    private boolean unitScopable;

    /** Only active codes are part of the catalog and count in the authorization context. */
    @Column(name = "IsActive", nullable = false)
    private boolean active;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    public PermissionEntity() {
    }

    public PermissionEntity(String id, String code, String resource, String action) {
        this.id = id;
        this.code = code;
        this.resource = resource;
        this.action = action;
        this.isDeleted = false;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }

    public String getResource() {
        return resource;
    }

    public void setResource(String resource) {
        this.resource = resource;
    }

    public String getAction() {
        return action;
    }

    public void setAction(String action) {
        this.action = action;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getModuleCode() {
        return moduleCode;
    }

    public void setModuleCode(String moduleCode) {
        this.moduleCode = moduleCode;
    }

    public String getKind() {
        return kind;
    }

    public void setKind(String kind) {
        this.kind = kind;
    }

    public String getScope() {
        return scope;
    }

    public void setScope(String scope) {
        this.scope = scope;
    }

    public boolean isDelegable() {
        return delegable;
    }

    public void setDelegable(boolean delegable) {
        this.delegable = delegable;
    }

    public boolean isHighRisk() {
        return highRisk;
    }

    public void setHighRisk(boolean highRisk) {
        this.highRisk = highRisk;
    }

    public boolean isUnitScopable() {
        return unitScopable;
    }

    public void setUnitScopable(boolean unitScopable) {
        this.unitScopable = unitScopable;
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    public boolean isDeleted() {
        return isDeleted;
    }

    public void setDeleted(boolean deleted) {
        isDeleted = deleted;
    }
}
