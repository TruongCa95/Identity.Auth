package com.identity.auth.interfaces.rest;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.domain.model.TenantContext;
import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasAnyRole('ADMIN', 'SYSTEM_ADMIN')")
public class TenantAdminController {

    private final SpringDataUserCredentialRepository userRepository;
    private final SpringDataRoleRepository roleRepository;
    private final SpringDataPermissionRepository permissionRepository;
    private final PasswordEncoder passwordEncoder;

    public TenantAdminController(SpringDataUserCredentialRepository userRepository,
                                 SpringDataRoleRepository roleRepository,
                                 SpringDataPermissionRepository permissionRepository,
                                 PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/users")
    public ResponseEntity<ApiResponse<List<UserAccountEntity>>> listUsers() {
        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }
        List<UserAccountEntity> users = userRepository.findByTenantIdAndIsDeletedFalse(tenantId);
        return ResponseEntity.ok(ApiResponse.success("Users retrieved successfully", users));
    }

    @PostMapping("/users")
    @Transactional
    public ResponseEntity<ApiResponse<UserAccountEntity>> createUser(@RequestBody Map<String, String> request) {
        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }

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
            throw new IllegalArgumentException("Role Code is required");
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

        // Find or provision role for this tenant
        RoleEntity role = roleRepository.findByTenantIdAndCode(tenantId, roleCode)
                .orElseGet(() -> {
                    String roleId = UUID.randomUUID().toString();
                    RoleEntity newRole = new RoleEntity(roleId, tenantId, roleCode, roleCode.toLowerCase() + " Role");
                    
                    if (roleCode.equalsIgnoreCase("ADMIN")) {
                        // Admin role gets all permissions
                        newRole.getPermissions().addAll(permissionRepository.findByIsDeletedFalse());
                    } else {
                        // User/Other roles get standard permissions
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

        return ResponseEntity.ok(ApiResponse.success("User created successfully", user));
    }

    @PutMapping("/users/{id}/status")
    public ResponseEntity<ApiResponse<UserAccountEntity>> toggleUserStatus(
            @PathVariable String id,
            @RequestBody Map<String, Boolean> request) {
        String tenantId = TenantContext.getCurrentTenantId();
        UserAccountEntity user = userRepository.findById(id)
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("User not found with ID: " + id));

        if (!user.getTenantId().equals(tenantId)) {
            throw new SecurityException("Unauthorized to modify user from another tenant");
        }

        Boolean enabled = request.get("enabled");
        if (enabled != null) {
            user.setEnabled(enabled);
            userRepository.save(user);
        }

        return ResponseEntity.ok(ApiResponse.success("User status updated successfully", user));
    }

    @PutMapping("/users/{id}/password")
    public ResponseEntity<ApiResponse<Void>> resetUserPassword(
            @PathVariable String id,
            @RequestBody Map<String, String> request) {
        String tenantId = TenantContext.getCurrentTenantId();
        UserAccountEntity user = userRepository.findById(id)
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("User not found with ID: " + id));

        if (!user.getTenantId().equals(tenantId)) {
            throw new SecurityException("Unauthorized to modify user from another tenant");
        }

        String newPassword = request.get("newPassword");
        if (newPassword == null || newPassword.isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        return ResponseEntity.ok(ApiResponse.success("Password reset successfully"));
    }

    @GetMapping("/roles")
    public ResponseEntity<ApiResponse<List<RoleEntity>>> listRoles() {
        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }
        List<RoleEntity> roles = roleRepository.findByTenantIdAndIsDeletedFalse(tenantId);
        return ResponseEntity.ok(ApiResponse.success("Roles retrieved successfully", roles));
    }

    @PostMapping("/roles")
    @Transactional
    public ResponseEntity<ApiResponse<RoleEntity>> createRole(@RequestBody Map<String, Object> request) {
        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }

        String code = (String) request.get("code");
        String name = (String) request.get("name");
        String description = (String) request.get("description");
        List<String> permissionCodes = (List<String>) request.get("permissionCodes");

        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("Role Code is required");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Role Name is required");
        }

        Optional<RoleEntity> existing = roleRepository.findByTenantIdAndCode(tenantId, code);
        if (existing.isPresent()) {
            throw new IllegalArgumentException("Role with code '" + code + "' already exists in this tenant");
        }

        String roleId = UUID.randomUUID().toString();
        RoleEntity role = new RoleEntity(roleId, tenantId, code.toUpperCase(), name);
        role.setDescription(description);

        if (permissionCodes != null && !permissionCodes.isEmpty()) {
            List<PermissionEntity> all = permissionRepository.findByIsDeletedFalse();
            for (PermissionEntity p : all) {
                if (permissionCodes.contains(p.getCode())) {
                    role.getPermissions().add(p);
                }
            }
        }

        roleRepository.save(role);
        return ResponseEntity.ok(ApiResponse.success("Role created successfully", role));
    }

    @PutMapping("/roles/{id}")
    @Transactional
    public ResponseEntity<ApiResponse<RoleEntity>> updateRole(
            @PathVariable String id,
            @RequestBody Map<String, Object> request) {
        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }

        RoleEntity role = roleRepository.findById(id)
                .filter(r -> !r.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("Role not found with ID: " + id));

        if (!role.getTenantId().equals(tenantId)) {
            throw new SecurityException("Unauthorized to modify role from another tenant");
        }

        String name = (String) request.get("name");
        String description = (String) request.get("description");
        List<String> permissionCodes = (List<String>) request.get("permissionCodes");

        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Role Name is required");
        }

        role.setName(name);
        role.setDescription(description);

        role.getPermissions().clear();
        if (permissionCodes != null && !permissionCodes.isEmpty()) {
            List<PermissionEntity> all = permissionRepository.findByIsDeletedFalse();
            for (PermissionEntity p : all) {
                if (permissionCodes.contains(p.getCode())) {
                    role.getPermissions().add(p);
                }
            }
        }

        roleRepository.save(role);
        return ResponseEntity.ok(ApiResponse.success("Role updated successfully", role));
    }

    @GetMapping("/permissions")
    public ResponseEntity<ApiResponse<List<PermissionEntity>>> listPermissions() {
        List<PermissionEntity> permissions = permissionRepository.findByIsDeletedFalse();
        return ResponseEntity.ok(ApiResponse.success("Permissions retrieved successfully", permissions));
    }
}
