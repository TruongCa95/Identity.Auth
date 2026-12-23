package com.identity.auth.infrastructure.persistence.entity;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

/**
 * A role held in one unit (HR extension, Phase 1). A row of {@code UserRoles} is a tenant-wide assignment, as
 * before; a row here limits the role to one unit, and only its unit-scopable permissions count there.
 */
@Entity
@Table(name = "UserUnitRoles")
@IdClass(UserUnitRoleEntity.Key.class)
public class UserUnitRoleEntity {

    /** Composite key (UserId, RoleId, OrgUnitId). */
    public static class Key implements Serializable {
        private String userId;
        private String roleId;
        private String orgUnitId;

        public Key() {
        }

        public Key(String userId, String roleId, String orgUnitId) {
            this.userId = userId;
            this.roleId = roleId;
            this.orgUnitId = orgUnitId;
        }

        public String userId() { return userId; }
        public String roleId() { return roleId; }
        public String orgUnitId() { return orgUnitId; }

        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && Objects.equals(userId, k.userId) && Objects.equals(roleId, k.roleId)
                    && Objects.equals(orgUnitId, k.orgUnitId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(userId, roleId, orgUnitId);
        }
    }

    @Id
    @Column(name = "UserId", nullable = false, length = 36)
    private String userId;

    @Id
    @Column(name = "RoleId", nullable = false, length = 36)
    private String roleId;

    @Id
    @Column(name = "OrgUnitId", nullable = false, length = 36)
    private String orgUnitId;

    @Column(name = "AssignedAt", nullable = false)
    private LocalDateTime assignedAt = LocalDateTime.now();

    @Column(name = "AssignedBy", length = 100)
    private String assignedBy;

    public UserUnitRoleEntity() {
    }

    public UserUnitRoleEntity(String userId, String roleId, String orgUnitId, String assignedBy) {
        this.userId = userId;
        this.roleId = roleId;
        this.orgUnitId = orgUnitId;
        this.assignedBy = assignedBy;
    }

    public String getUserId() { return userId; }
    public String getRoleId() { return roleId; }
    public String getOrgUnitId() { return orgUnitId; }
    public LocalDateTime getAssignedAt() { return assignedAt; }
    public String getAssignedBy() { return assignedBy; }
}
