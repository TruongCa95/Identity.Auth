package com.identity.auth.interfaces.rest;

import com.identity.auth.domain.model.PasswordPolicy;
import com.identity.auth.domain.port.out.RefreshTokenRepository;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * Platform administration across tenants. Every endpoint requires an active SYSTEM_ADMIN of a configured platform
 * tenant ({@code security.platform.tenant-ids}), checked in the database on each call; the role claim in the
 * token is not trusted.
 * <p>
 * Phase 2: tenant status, users and their status change the tenant's policy version in the same transaction. A new
 * tenant's ADMIN role starts with no permissions; grants come only from the signed mapping or an administrator.
 */
@RestController
@RequestMapping("/api/platform/tenants")
@PreAuthorize("@access.isSystemAdmin()")
public class PlatformTenantController {

    private final SpringDataTenantRepository tenantRepository;
    private final SpringDataUserCredentialRepository userRepository;
    private final SpringDataRoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final PolicyVersionService policyVersions;
    private final RoleAdministrationService administration;
    private final RefreshTokenRepository refreshTokens;

    public PlatformTenantController(SpringDataTenantRepository tenantRepository,
                                    SpringDataUserCredentialRepository userRepository,
                                    SpringDataRoleRepository roleRepository,
                                    PasswordEncoder passwordEncoder,
                                    PolicyVersionService policyVersions,
                                    RoleAdministrationService administration,
                                    RefreshTokenRepository refreshTokens) {
        this.administration = administration;
        this.refreshTokens = refreshTokens;
        this.tenantRepository = tenantRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.policyVersions = policyVersions;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<Page<TenantEntity>>> listTenants(
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size) {
        Page<TenantEntity> tenantsPage = tenantRepository.searchTenants(search, PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")));
        return ResponseEntity.ok(ApiResponse.success("Tenants page retrieved successfully", tenantsPage));
    }

    @GetMapping("/{id}")
    public ResponseEntity<ApiResponse<TenantEntity>> getTenantDetail(@PathVariable String id) {
        TenantEntity tenant = tenantRepository.findById(id)
                .filter(t -> !t.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("Tenant not found with ID: " + id));
        return ResponseEntity.ok(ApiResponse.success("Tenant retrieved successfully", tenant));
    }

    @PostMapping
    @Transactional
    public ResponseEntity<ApiResponse<Map<String, Object>>> createTenant(@RequestBody Map<String, String> request) {
        String name = request.get("name");
        String slug = request.get("slug");
        String domain = request.get("domain");
        String description = request.get("description");

        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Tenant Name is required");
        }
        if (slug == null || slug.isBlank()) {
            throw new IllegalArgumentException("Tenant Slug is required");
        }

        if (tenantRepository.existsBySlug(slug)) {
            throw new IllegalArgumentException("Tenant Slug '" + slug + "' is already in use");
        }

        String tenantId = UUID.randomUUID().toString();

        TenantEntity tenant = new TenantEntity(tenantId, name, slug, "ACTIVE");
        tenant.setDomain(domain);
        tenant.setDescription(description);
        tenantRepository.save(tenant);

        // Create Tenant Admin Role
        String roleId = UUID.randomUUID().toString();
        RoleEntity adminRole = new RoleEntity(roleId, tenantId, "ADMIN", "Tenant Administrator");
        adminRole.setDescription("Administrator role for tenant " + name);
        
        // The tenant's ADMIN system role: it holds every tenant-scope permission by definition (Phase 3).
        adminRole.setSystem(true);
        roleRepository.save(adminRole);
        policyVersions.changed(tenantId);
        administration.auditPlatformChange(tenantId, "TENANT_CREATE", "TENANT", tenantId, "slug=" + slug);

        Map<String, Object> result = new HashMap<>();
        result.put("tenant", tenant);

        return ResponseEntity.ok(ApiResponse.success("Tenant created successfully", result));
    }

    @PutMapping("/{id}/status")
    @Transactional
    public ResponseEntity<ApiResponse<TenantEntity>> updateTenantStatus(
            @PathVariable String id,
            @RequestBody Map<String, String> request) {
        String status = request.get("status");
        if (status == null || (!status.equals("ACTIVE") && !status.equals("INACTIVE"))) {
            throw new IllegalArgumentException("Invalid status value. Must be ACTIVE or INACTIVE");
        }

        TenantEntity tenant = tenantRepository.findById(id)
                .filter(t -> !t.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("Tenant not found with ID: " + id));

        tenant.setStatus(status);
        tenantRepository.save(tenant);
        policyVersions.changed(id);
        administration.auditPlatformChange(id, "TENANT_STATUS", "TENANT", id, "status=" + status);

        return ResponseEntity.ok(ApiResponse.success("Tenant status updated successfully to " + status, tenant));
    }

    @PutMapping("/{id}")
    @Transactional
    public ResponseEntity<ApiResponse<TenantEntity>> updateTenant(
            @PathVariable String id,
            @RequestBody Map<String, String> request) {
        String name = request.get("name");
        String domain = request.get("domain");
        String description = request.get("description");

        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Tenant Name is required");
        }

        TenantEntity tenant = tenantRepository.findById(id)
                .filter(t -> !t.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("Tenant not found with ID: " + id));

        tenant.setName(name);
        tenant.setDomain(domain);
        tenant.setDescription(description);
        tenantRepository.save(tenant);

        return ResponseEntity.ok(ApiResponse.success("Tenant updated successfully", tenant));
    }

    @GetMapping("/{tenantId}/users")
    public ResponseEntity<ApiResponse<List<UserAccountEntity>>> listTenantUsers(@PathVariable String tenantId) {
        List<UserAccountEntity> users = userRepository.findByTenantIdAndIsDeletedFalse(tenantId);
        return ResponseEntity.ok(ApiResponse.success("Tenant users retrieved successfully", users));
    }

    @PostMapping("/{tenantId}/users")
    @Transactional
    public ResponseEntity<ApiResponse<UserAccountEntity>> createTenantUser(
            @PathVariable String tenantId,
            @RequestBody Map<String, String> request) {
        String username = request.get("username");
        String email = request.get("email");
        String password = request.get("password");
        String roleCode = request.get("roleCode");

        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        PasswordPolicy.requireValid(password, username);
        if (roleCode == null || roleCode.isBlank()) {
            roleCode = "USER";
        }

        if (userRepository.existsByTenantIdAndUsername(tenantId, username)) {
            throw new IllegalArgumentException("Username '" + username + "' is already in use");
        }

        if (roleCode.equalsIgnoreCase("ADMIN")) {
            List<UserAccountEntity> tenantUsers = userRepository.findByTenantIdAndIsDeletedFalse(tenantId);
            boolean hasAdmin = tenantUsers.stream()
                    .anyMatch(u -> u.getRoles().stream().anyMatch(r -> r.getCode().equalsIgnoreCase("ADMIN")));
            if (hasAdmin) {
                throw new IllegalArgumentException("This tenant already has an administrator account. You cannot create multiple admin accounts per tenant.");
            }
        }

        String finalRoleCode = roleCode;
        RoleEntity role = roleRepository.findByTenantIdAndCode(tenantId, roleCode)
                .orElseGet(() -> {
                    String roleId = UUID.randomUUID().toString();
                    // No implicit grants: a role created on the fly starts with no permissions.
                    RoleEntity newRole = new RoleEntity(roleId, tenantId, finalRoleCode, finalRoleCode.toLowerCase() + " Role");
                    newRole.setSystem(finalRoleCode.equalsIgnoreCase(RoleAdministrationService.ADMIN));
                    return roleRepository.save(newRole);
                });

        String userId = UUID.randomUUID().toString();
        String encodedPassword = passwordEncoder.encode(password);

        UserAccountEntity user = new UserAccountEntity(
                userId,
                tenantId,
                username,
                email != null && !email.isBlank() ? email : username + "@" + tenantId + ".com",
                encodedPassword
        );
        user.getRoles().add(role);
        userRepository.save(user);
        policyVersions.changed(tenantId);
        administration.auditPlatformChange(tenantId, "USER_CREATE", "USER", user.getId(), "roles=[" + role.getCode() + "]");

        return ResponseEntity.ok(ApiResponse.success("Tenant user created successfully", user));
    }

    @PutMapping("/{tenantId}/users/{userId}/password")
    public ResponseEntity<ApiResponse<Void>> resetTenantUserPassword(
            @PathVariable String tenantId,
            @PathVariable String userId,
            @RequestBody Map<String, String> request) {
        UserAccountEntity user = userRepository.findById(userId)
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("User not found with ID: " + userId));

        if (!user.getTenantId().equals(tenantId)) {
            throw new SecurityException("User does not belong to specified tenant");
        }

        String newPassword = request.get("newPassword");
        PasswordPolicy.requireValid(newPassword, user.getUsername());

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        // Every session of the user ends: whoever knew or stole the old credentials is signed out.
        refreshTokens.revokeAllForUser(user.getId());

        return ResponseEntity.ok(ApiResponse.success("Password reset successfully"));
    }

    /** Enables or disables a user of the given tenant (replaces calling /api/admin with another tenant's header). */
    @PutMapping("/{tenantId}/users/{userId}/status")
    @Transactional
    public ResponseEntity<ApiResponse<UserAccountEntity>> updateTenantUserStatus(
            @PathVariable String tenantId,
            @PathVariable String userId,
            @RequestBody Map<String, Boolean> request) {
        UserAccountEntity user = userRepository.findById(userId)
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("User not found with ID: " + userId));

        if (!user.getTenantId().equals(tenantId)) {
            throw new SecurityException("User does not belong to specified tenant");
        }

        Boolean enabled = request.get("enabled");
        if (enabled == null) {
            throw new IllegalArgumentException("enabled is required");
        }
        user.setEnabled(enabled);
        userRepository.save(user);
        policyVersions.changed(tenantId);
        administration.auditPlatformChange(tenantId, "USER_STATUS", "USER", user.getId(), "enabled=" + enabled);

        return ResponseEntity.ok(ApiResponse.success("User status updated successfully", user));
    }
}
