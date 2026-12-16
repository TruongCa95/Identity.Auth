package com.identity.auth.interfaces.rest;

import java.util.List;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService.AuditView;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService.Matrix;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService.RoleView;

/**
 * The permission matrix of the caller's own tenant (Phase 3): modules × actions × roles. The tenant is always the
 * token's; every change carries the policy version it was made on ({@code expectedVersion}) and fails with 409 when
 * someone else changed the tenant's permissions meanwhile. The escalation guard and audit are in
 * {@link RoleAdministrationService}.
 */
@RestController
@RequestMapping("/api/admin/authorization")
public class AuthorizationAdminController {

    public record PermissionsRequest(Long expectedVersion, List<String> permissions) {
    }

    public record RenameRoleRequest(Long expectedVersion, String name, String description) {
    }

    public record CreateRoleRequest(Long expectedVersion, String code, String name, String description, List<String> permissions) {
    }

    private final RoleAdministrationService service;

    public AuthorizationAdminController(RoleAdministrationService service) {
        this.service = service;
    }

    /**
     * The caller's own Auth-service permissions (USER_ADMIN.*, AUTHZ_ADMIN.*), so the frontend can show the
     * administration screens only to those who can use them. Display only: every call is checked on its own.
     */
    @GetMapping("/me")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<Map<String, Object>>> myPermissions() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(ApiResponse.success("Your administration permissions", Map.of(
                        "permissions", service.myAdministrationPermissions(),
                        "platformAdmin", service.isPlatformAdministrator())));
    }

    @GetMapping("/matrix")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_VIEW')")
    public ResponseEntity<ApiResponse<Matrix>> matrix() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(ApiResponse.success("Permission matrix", service.matrix()));
    }

    @PostMapping("/roles")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_CREATE')")
    public ResponseEntity<ApiResponse<RoleView>> createRole(@RequestBody CreateRoleRequest request) {
        requireVersion(request.expectedVersion());
        return ResponseEntity.ok(ApiResponse.success("Role created", service.createRole(request.code(), request.name(),
                request.description(), request.permissions(), request.expectedVersion())));
    }

    @PutMapping("/roles/{roleId}/permissions")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_UPDATE')")
    public ResponseEntity<ApiResponse<RoleView>> setRolePermissions(@PathVariable String roleId, @RequestBody PermissionsRequest request) {
        requireVersion(request.expectedVersion());
        if (request.permissions() == null) {
            throw new IllegalArgumentException("permissions is required (an empty list removes every permission)");
        }
        return ResponseEntity.ok(ApiResponse.success("Role permissions saved",
                service.setRolePermissions(roleId, request.permissions(), request.expectedVersion())));
    }

    /** Name and description only; the permissions are set with PUT .../permissions. */
    @PutMapping("/roles/{roleId}")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_UPDATE')")
    public ResponseEntity<ApiResponse<RoleView>> renameRole(@PathVariable String roleId, @RequestBody RenameRoleRequest request) {
        requireVersion(request.expectedVersion());
        return ResponseEntity.ok(ApiResponse.success("Role saved",
                service.updateRole(roleId, request.name(), request.description(), null, request.expectedVersion())));
    }

    @DeleteMapping("/roles/{roleId}")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_DELETE')")
    public ResponseEntity<ApiResponse<Map<String, String>>> deleteRole(@PathVariable String roleId, @RequestParam Long expectedVersion) {
        service.deleteRole(roleId, expectedVersion);
        return ResponseEntity.ok(ApiResponse.success("Role deleted", Map.of("id", roleId)));
    }

    @GetMapping("/audit")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.AUDIT_VIEW')")
    public ResponseEntity<ApiResponse<List<AuditView>>> audit(@RequestParam(defaultValue = "50") int limit) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(ApiResponse.success("Permission changes", service.recentAudit(limit)));
    }

    private static void requireVersion(Long expectedVersion) {
        if (expectedVersion == null) {
            throw new IllegalArgumentException("expectedVersion is required: send the policyVersion the matrix was loaded with");
        }
    }
}
