package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "Permissions")
public class PermissionEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "Code", nullable = false, length = 100, unique = true)
    private String code;

    @Column(name = "Resource", nullable = false, length = 100)
    private String resource;

    @Column(name = "Action", nullable = false, length = 100)
    private String action;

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

    public boolean isDeleted() {
        return isDeleted;
    }

    public void setDeleted(boolean deleted) {
        isDeleted = deleted;
    }
}
