package com.identity.auth.infrastructure.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.Table;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "Users")
public class UserAccountEntity {

    @Id
    @Column(name = "Id", nullable = false, length = 36)
    private String id;

    @Column(name = "TenantId", nullable = false, length = 36)
    private String tenantId;

    @Column(name = "Username", nullable = false, length = 100)
    private String username;

    @Column(name = "Email", nullable = false, length = 255)
    private String email;

    @JsonIgnore
    @Column(name = "PasswordHash", nullable = false, length = 512)
    private String passwordHash;

    @Column(name = "FirstName", length = 100)
    private String firstName;

    @Column(name = "LastName", length = 100)
    private String lastName;

    @Column(name = "PhoneNumber", length = 50)
    private String phoneNumber;

    @Column(name = "Address", length = 255)
    private String address;

    /** Generated name of the avatar file in the avatar directory; never sent to clients. */
    @JsonIgnore
    @Column(name = "AvatarFileName", length = 100)
    private String avatarFileName;

    @JsonIgnore
    @Column(name = "AvatarUpdatedAt")
    private Instant avatarUpdatedAt;

    @Column(name = "IsEnabled", nullable = false)
    private boolean isEnabled = true;

    @Column(name = "IsLocked", nullable = false)
    private boolean isLocked = false;

    @Column(name = "IsDeleted", nullable = false)
    private boolean isDeleted = false;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "UserRoles",
            joinColumns = @JoinColumn(name = "UserId"),
            inverseJoinColumns = @JoinColumn(name = "RoleId")
    )
    private Set<RoleEntity> roles = new HashSet<>();

    public UserAccountEntity() {
    }

    public UserAccountEntity(String id, String tenantId, String username, String email, String passwordHash) {
        this.id = id;
        this.tenantId = tenantId;
        this.username = username;
        this.email = email;
        this.passwordHash = passwordHash;
        this.isEnabled = true;
        this.isLocked = false;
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

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public String getFirstName() {
        return firstName;
    }

    public void setFirstName(String firstName) {
        this.firstName = firstName;
    }

    public String getLastName() {
        return lastName;
    }

    public void setLastName(String lastName) {
        this.lastName = lastName;
    }

    public String getPhoneNumber() {
        return phoneNumber;
    }

    public void setPhoneNumber(String phoneNumber) {
        this.phoneNumber = phoneNumber;
    }

    public String getAddress() {
        return address;
    }

    public void setAddress(String address) {
        this.address = address;
    }

    public String getAvatarFileName() {
        return avatarFileName;
    }

    /** Sets the avatar, or removes it when the file name is null. */
    public void setAvatar(String fileName, Instant updatedAt) {
        this.avatarFileName = fileName;
        this.avatarUpdatedAt = fileName == null ? null : updatedAt;
    }

    /** What clients see instead of the file name: a cache-busting version, null when the user has no avatar. */
    @JsonProperty("avatarVersion")
    public Long avatarVersion() {
        return avatarFileName == null || avatarUpdatedAt == null ? null : avatarUpdatedAt.toEpochMilli();
    }

    public boolean isEnabled() {
        return isEnabled;
    }

    public void setEnabled(boolean enabled) {
        isEnabled = enabled;
    }

    public boolean isLocked() {
        return isLocked;
    }

    public void setLocked(boolean locked) {
        isLocked = locked;
    }

    public boolean isDeleted() {
        return isDeleted;
    }

    public void setDeleted(boolean deleted) {
        isDeleted = deleted;
    }

    public Set<RoleEntity> getRoles() {
        return roles;
    }

    public void setRoles(Set<RoleEntity> roles) {
        this.roles = roles;
    }
}
