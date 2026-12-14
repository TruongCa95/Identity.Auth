package com.identity.auth.interfaces.rest;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/platform/tenants")
// @PreAuthorize("hasRole('SYSTEM_ADMIN')")
public class PlatformTenantController {

    private final SpringDataTenantRepository tenantRepository;
    private final SpringDataUserCredentialRepository userRepository;
    private final SpringDataRoleRepository roleRepository;
    private final SpringDataPermissionRepository permissionRepository;
    private final PasswordEncoder passwordEncoder;

    public PlatformTenantController(SpringDataTenantRepository tenantRepository,
                                    SpringDataUserCredentialRepository userRepository,
                                    SpringDataRoleRepository roleRepository,
                                    SpringDataPermissionRepository permissionRepository,
                                    PasswordEncoder passwordEncoder) {
        this.tenantRepository = tenantRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.passwordEncoder = passwordEncoder;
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
        
        List<PermissionEntity> allPermissions = permissionRepository.findByIsDeletedFalse();
        adminRole.getPermissions().addAll(allPermissions);
        roleRepository.save(adminRole);

        Map<String, Object> result = new HashMap<>();
        result.put("tenant", tenant);

        return ResponseEntity.ok(ApiResponse.success("Tenant created successfully", result));
    }

    @PutMapping("/{id}/status")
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
        if (password == null || password.isBlank()) {
            throw new IllegalArgumentException("Password is required");
        }
        if (roleCode == null || roleCode.isBlank()) {
            roleCode = "USER";
        }

        if (userRepository.existsByUsername(username)) {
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
                    RoleEntity newRole = new RoleEntity(roleId, tenantId, finalRoleCode, finalRoleCode.toLowerCase() + " Role");
                    if (finalRoleCode.equalsIgnoreCase("ADMIN")) {
                        newRole.getPermissions().addAll(permissionRepository.findByIsDeletedFalse());
                    } else {
                        List<PermissionEntity> all = permissionRepository.findByIsDeletedFalse();
                        for (PermissionEntity p : all) {
                            if (p.getCode().startsWith("timesheet:") || p.getCode().startsWith("student:") || p.getCode().startsWith("classroom:")) {
                                newRole.getPermissions().add(p);
                            }
                        }
                    }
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
        if (newPassword == null || newPassword.isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        return ResponseEntity.ok(ApiResponse.success("Password reset successfully"));
    }
}
