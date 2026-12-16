package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.Table;

import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "roles")
public class RoleEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    @Column(name = "Code", nullable = false, length = 50)
    private String code;

    @Column(name = "Description", nullable = true, length = 255)
    private String description;

    @Column(name = "Name", nullable = false, length = 100)
    private String name;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    /**
     * A system role (the tenant's ADMIN): holds every active tenant-scope permission by definition, and can be
     * neither edited nor deleted.
     */
    @Column(name = "IsSystem", nullable = false)
    private boolean system = false;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(name = "RolePermissions", joinColumns = @JoinColumn(name = "RoleId"), inverseJoinColumns = @JoinColumn(name = "PermissionId"))
    private Set<PermissionEntity> permissions = new HashSet<>();

    public RoleEntity() {
    }

    public RoleEntity(String id, String tenantId, String code, String name) {
        this.id = id;
        this.tenantId = tenantId;
        this.code = code;
        this.name = name;
        this.isDeleted = false;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public void setTenantId(String tenantId) {
        this.tenantId = tenantId;
    }

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public boolean isDeleted() {
        return isDeleted;
    }

    public void setDeleted(boolean deleted) {
        isDeleted = deleted;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public boolean isSystem() {
        return system;
    }

    public void setSystem(boolean system) {
        this.system = system;
    }

    public Set<PermissionEntity> getPermissions() {
        return permissions;
    }

    public void setPermissions(Set<PermissionEntity> permissions) {
        this.permissions = permissions;
    }
}
