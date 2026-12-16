package com.identity.auth.interfaces.rest;

import com.identity.auth.domain.model.PasswordPolicy;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.interfaces.rest.dto.UserViews.DirectoryView;
import com.identity.auth.interfaces.rest.dto.UserViews.MemberView;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.CurrentUserAccess;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService.Actor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * Tenant-level user and role administration.
 * <p>
 * The tenant is always the authenticated caller's own (from the validated token), never a header or parameter.
 * Every active member may read the colleague directory ({@code GET /users/directory}: names and roles, no contact
 * details); the full member list with e-mail, phone, address and status needs USER_ADMIN.VIEW. Users are always
 * returned as views ({@link MemberView}, {@link DirectoryView}), never as entities.
 * <p>
 * Phase 3: every change needs its USER_ADMIN / AUTHZ_ADMIN permission, read from the database on each call (the
 * tenant's ADMIN system role holds them all), and passes the escalation guard of {@link RoleAdministrationService}:
 * an administrator acts only on users no more powerful than themselves, assigns or removes only roles whose
 * permissions they hold, and can never leave the tenant without an active administrator. Each change increments the
 * tenant's policy version and is audited in the same transaction. Reserved platform role codes can never be created
 * or assigned here, and new roles start without permissions.
 */
@RestController
@RequestMapping("/api/admin")
public class TenantAdminController {

    private final SpringDataUserCredentialRepository userRepository;
    private final SpringDataRoleRepository roleRepository;
    private final SpringDataPermissionRepository permissionRepository;
    private final PasswordEncoder passwordEncoder;
    private final CurrentUserAccess access;
    private final PolicyVersionService policyVersions;
    private final RoleAdministrationService administration;
    private final RefreshTokenRepository refreshTokens;

    public TenantAdminController(SpringDataUserCredentialRepository userRepository,
            SpringDataRoleRepository roleRepository,
            SpringDataPermissionRepository permissionRepository,
            PasswordEncoder passwordEncoder,
            CurrentUserAccess access,
            PolicyVersionService policyVersions,
            RoleAdministrationService administration,
            RefreshTokenRepository refreshTokens) {
        this.refreshTokens = refreshTokens;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.passwordEncoder = passwordEncoder;
        this.access = access;
        this.policyVersions = policyVersions;
        this.administration = administration;
    }

    /** The codes a tenant role can hold: active catalog codes of tenant scope (never platform or legacy codes). */
    private List<PermissionEntity> grantablePermissions() {
        return permissionRepository.findByIsDeletedFalse().stream()
                .filter(p -> p.isActive() && PermissionEntity.SCOPE_TENANT.equals(p.getScope()))
                .toList();
    }

    private static void rejectReservedRoleCodes(Collection<String> roleCodes) {
        if (roleCodes != null && roleCodes.stream().anyMatch(CurrentUserAccess::isReservedRoleCode)) {
            throw new SecurityException("This role cannot be created or assigned by a tenant administrator");
        }
    }

    private static List<String> roleCodes(Map<String, Object> request) {
        List<String> roleCodes = new ArrayList<>();
        Object rolesObj = request.get("roleCodes");
        if (rolesObj instanceof List<?>) {
            for (Object o : (List<?>) rolesObj) {
                if (o instanceof String)
                    roleCodes.add((String) o);
            }
        } else if (request.get("roleCode") instanceof String singleRole) {
            roleCodes.add(singleRole);
        }
        return roleCodes;
    }

    private static Long expectedVersion(Map<String, ?> request) {
        Object value = request.get("expectedVersion");
        return value instanceof Number n ? n.longValue() : null;
    }

    /** Existing roles by code; an unknown code becomes a new, empty role (ADMIN always as the system role). */
    private Set<RoleEntity> resolveRoles(String tenantId, List<String> roleCodes) {
        Set<RoleEntity> resolved = new LinkedHashSet<>();
        for (String roleCode : roleCodes) {
            if (roleCode.equalsIgnoreCase(RoleAdministrationService.ADMIN)) {
                resolved.add(administration.adminRole(tenantId));
                continue;
            }
            resolved.add(roleRepository.findByTenantIdAndCode(tenantId, roleCode)
                    .filter(r -> !r.isDeleted())
                    .orElseGet(() -> roleRepository.save(
                            new RoleEntity(UUID.randomUUID().toString(), tenantId, roleCode, roleCode.toLowerCase() + " Role"))));
        }
        return resolved;
    }

    private UserAccountEntity userOfTenant(String id, String tenantId) {
        UserAccountEntity user = userRepository.findById(id)
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("User not found with ID: " + id));
        if (!user.getTenantId().equals(tenantId)) {
            throw new SecurityException("Unauthorized to modify user from another tenant");
        }
        return user;
    }

    /** The tenant's members with contact details and status, for user administration. */
    @GetMapping("/users")
    @PreAuthorize("@access.can('USER_ADMIN.VIEW')")
    public ResponseEntity<ApiResponse<List<MemberView>>> listUsers() {
        List<MemberView> users = userRepository.findByTenantIdAndIsDeletedFalse(access.requireTenantId()).stream()
                .map(MemberView::of)
                .toList();
        return ResponseEntity.ok(ApiResponse.success("Users retrieved successfully", users));
    }

    /** Every member's colleagues: names, roles and picture only (teacher pickers, names in lists and logs). */
    @GetMapping("/users/directory")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<List<DirectoryView>>> directory() {
        List<DirectoryView> users = userRepository.findByTenantIdAndIsDeletedFalse(access.requireTenantId()).stream()
                .map(DirectoryView::of)
                .toList();
        return ResponseEntity.ok(ApiResponse.success("Users retrieved successfully", users));
    }

    @PostMapping("/users")
    @PreAuthorize("@access.can('USER_ADMIN.CREATE')")
    @Transactional
    public ResponseEntity<ApiResponse<MemberView>> createUser(@RequestBody Map<String, Object> request) {
        Actor actor = administration.actor();
        String tenantId = actor.tenantId();
        policyVersions.lockAndCheck(tenantId, expectedVersion(request));

        String username = (String) request.get("username");
        String email = (String) request.get("email");
        String password = (String) request.get("password");
        String firstName = (String) request.get("firstName");
        String lastName = (String) request.get("lastName");
        String phoneNumber = (String) request.get("phoneNumber");
        String address = (String) request.get("address");
        List<String> roleCodes = roleCodes(request);

        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        PasswordPolicy.requireValid(password, username);
        if (roleCodes.isEmpty()) {
            throw new IllegalArgumentException("Ít nhất một Vai trò phải được chọn!");
        }
        rejectReservedRoleCodes(roleCodes);

        if (email != null && !email.isBlank()) {
            if (!email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) {
                throw new IllegalArgumentException("Email không đúng định dạng!");
            }
        }

        if (phoneNumber != null && !phoneNumber.isBlank()) {
            if (!phoneNumber.matches("^(0|\\+84)[0-9]{9,10}$")) {
                throw new IllegalArgumentException("Số điện thoại không đúng định dạng Việt Nam (VD: 0912345678)!");
            }
        }

        if (userRepository.existsByTenantIdAndUsername(tenantId, username)) {
            throw new IllegalArgumentException("Username '" + username + "' is already in use");
        }

        if (roleCodes.stream().anyMatch(rc -> rc.equalsIgnoreCase("ADMIN"))) {
            List<UserAccountEntity> tenantUsers = userRepository.findByTenantIdAndIsDeletedFalse(tenantId);
            boolean hasAdmin = tenantUsers.stream()
                    .anyMatch(u -> u.getRoles().stream().anyMatch(r -> r.getCode().equalsIgnoreCase("ADMIN")));
            if (hasAdmin) {
                throw new IllegalArgumentException(
                        "This tenant already has an administrator account. You cannot create multiple admin accounts per tenant.");
            }
        }

        Set<RoleEntity> roles = resolveRoles(tenantId, roleCodes);
        administration.ensureCanAssign(actor, Set.of(), roles, "USER_CREATE");

        UserAccountEntity user = new UserAccountEntity(
                UUID.randomUUID().toString(),
                tenantId,
                username,
                email != null && !email.isBlank() ? email : username + "@" + tenantId + ".com",
                passwordEncoder.encode(password));
        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setPhoneNumber(phoneNumber);
        user.setAddress(address);
        user.getRoles().addAll(roles);

        userRepository.save(user);
        administration.commit(actor, "USER_CREATE", "USER", user.getId(), "roles=" + codes(roles));
        return ResponseEntity.ok(ApiResponse.success("User created successfully", MemberView.of(user)));
    }

    @PutMapping("/users/{id}/status")
    @PreAuthorize("@access.can('USER_ADMIN.STATUS')")
    @Transactional
    public ResponseEntity<ApiResponse<MemberView>> toggleUserStatus(
            @PathVariable String id,
            @RequestBody Map<String, Object> request) {
        Actor actor = administration.actor();
        policyVersions.lockAndCheck(actor.tenantId(), expectedVersion(request));
        UserAccountEntity user = userOfTenant(id, actor.tenantId());

        if (request.get("enabled") instanceof Boolean enabled && enabled != user.isEnabled()) {
            administration.ensureCanManageUser(actor, user, "USER_STATUS");
            long admins = administration.activeAdministrators(actor.tenantId());
            user.setEnabled(enabled);
            userRepository.save(user);
            administration.ensureAdministratorRemains(actor, admins, "USER_STATUS");
            administration.commit(actor, "USER_STATUS", "USER", user.getId(), "enabled=" + enabled);
        }

        return ResponseEntity.ok(ApiResponse.success("User status updated successfully", MemberView.of(user)));
    }

    @PutMapping("/users/{id}/password")
    @PreAuthorize("@access.can('USER_ADMIN.PASSWORD_RESET')")
    @Transactional
    public ResponseEntity<ApiResponse<Void>> resetUserPassword(
            @PathVariable String id,
            @RequestBody Map<String, String> request) {
        Actor actor = administration.actor();
        UserAccountEntity user = userOfTenant(id, actor.tenantId());
        // A password reset on a more powerful account would be a takeover.
        administration.ensureCanManageUser(actor, user, "USER_PASSWORD_RESET");

        String newPassword = request.get("newPassword");
        PasswordPolicy.requireValid(newPassword, user.getUsername());

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        // Every session of the user ends: whoever knew or stole the old credentials is signed out.
        refreshTokens.revokeAllForUser(user.getId());

        return ResponseEntity.ok(ApiResponse.success("Password reset successfully"));
    }

    @PutMapping("/users/{id}")
    @PreAuthorize("@access.can('USER_ADMIN.UPDATE')")
    @Transactional
    public ResponseEntity<ApiResponse<MemberView>> updateUser(
            @PathVariable String id,
            @RequestBody Map<String, Object> request) {
        Actor actor = administration.actor();
        String tenantId = actor.tenantId();
        policyVersions.lockAndCheck(tenantId, expectedVersion(request));
        UserAccountEntity user = userOfTenant(id, tenantId);
        administration.ensureCanManageUser(actor, user, "USER_UPDATE");

        String email = (String) request.get("email");
        String firstName = (String) request.get("firstName");
        String lastName = (String) request.get("lastName");
        String phoneNumber = (String) request.get("phoneNumber");
        String address = (String) request.get("address");

        if (email != null && !email.isBlank()) {
            if (!email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) {
                throw new IllegalArgumentException("Email không đúng định dạng!");
            }
            user.setEmail(email);
        }

        if (phoneNumber != null && !phoneNumber.isBlank()) {
            if (!phoneNumber.matches("^(0|\\+84)[0-9]{9,10}$")) {
                throw new IllegalArgumentException("Số điện thoại không đúng định dạng Việt Nam!");
            }
        }

        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setPhoneNumber(phoneNumber);
        user.setAddress(address);

        List<String> roleCodes = request.get("roleCodes") instanceof List<?> ? roleCodes(request) : List.of();
        rejectReservedRoleCodes(roleCodes);
        String change = "profile";
        if (!roleCodes.isEmpty()) {
            Set<RoleEntity> before = new LinkedHashSet<>(user.getRoles());
            Set<RoleEntity> after = resolveRoles(tenantId, roleCodes);
            if (!codes(before).equals(codes(after))) {
                administration.ensureCanAssign(actor, before, after, "USER_ROLES_SET");
                long admins = administration.activeAdministrators(tenantId);
                user.getRoles().clear();
                user.getRoles().addAll(after);
                userRepository.save(user);
                administration.ensureAdministratorRemains(actor, admins, "USER_ROLES_SET");
                change = "roles " + codes(before) + " -> " + codes(after);
            }
        }

        userRepository.save(user);
        administration.commit(actor, change.startsWith("roles") ? "USER_ROLES_SET" : "USER_UPDATE", "USER", user.getId(), change);
        return ResponseEntity.ok(ApiResponse.success("User updated successfully", MemberView.of(user)));
    }

    @DeleteMapping("/users/{id}")
    @PreAuthorize("@access.can('USER_ADMIN.DELETE')")
    @Transactional
    public ResponseEntity<ApiResponse<Void>> deleteUser(@PathVariable String id) {
        Actor actor = administration.actor();
        policyVersions.lockAndCheck(actor.tenantId(), null);
        UserAccountEntity user = userOfTenant(id, actor.tenantId());
        if (user.getId().equals(actor.userId())) {
            throw new IllegalArgumentException("You cannot delete your own account");
        }
        administration.ensureCanManageUser(actor, user, "USER_DELETE");

        long admins = administration.activeAdministrators(actor.tenantId());
        user.setDeleted(true);
        userRepository.save(user);
        administration.ensureAdministratorRemains(actor, admins, "USER_DELETE");
        administration.commit(actor, "USER_DELETE", "USER", user.getId(), "deleted");

        return ResponseEntity.ok(ApiResponse.success("User deleted successfully"));
    }

    @GetMapping("/roles")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<List<RoleEntity>>> listRoles() {
        String tenantId = access.requireTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant context is required");
        }
        List<RoleEntity> roles = roleRepository.findByTenantIdAndIsDeletedFalse(tenantId);
        return ResponseEntity.ok(ApiResponse.success("Roles retrieved successfully", roles));
    }

    /** The older role editor: the same guard, audit and version handling as the permission matrix. */
    @PostMapping("/roles")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_CREATE')")
    @SuppressWarnings("unchecked")
    public ResponseEntity<ApiResponse<RoleEntity>> createRole(@RequestBody Map<String, Object> request) {
        var created = administration.createRole((String) request.get("code"), (String) request.get("name"),
                (String) request.get("description"), (List<String>) request.get("permissionCodes"), expectedVersion(request));
        return ResponseEntity.ok(ApiResponse.success("Role created successfully", roleRepository.findById(created.id()).orElseThrow()));
    }

    @PutMapping("/roles/{id}")
    @PreAuthorize("@access.can('AUTHZ_ADMIN.ROLE_UPDATE')")
    @SuppressWarnings("unchecked")
    public ResponseEntity<ApiResponse<RoleEntity>> updateRole(
            @PathVariable String id,
            @RequestBody Map<String, Object> request) {
        administration.updateRole(id, (String) request.get("name"), (String) request.get("description"),
                (List<String>) request.get("permissionCodes"), expectedVersion(request));
        return ResponseEntity.ok(ApiResponse.success("Role updated successfully", roleRepository.findById(id).orElseThrow()));
    }

    @GetMapping("/permissions")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<List<PermissionEntity>>> listPermissions() {
        // Only what a tenant role can actually hold: the active tenant-scope catalog.
        return ResponseEntity.ok(ApiResponse.success("Permissions retrieved successfully", grantablePermissions()));
    }

    private static List<String> codes(Collection<RoleEntity> roles) {
        return roles.stream().map(RoleEntity::getCode).sorted().toList();
    }
}
