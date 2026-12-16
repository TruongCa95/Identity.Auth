package com.identity.auth.infrastructure.security.authz;

import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/**
 * A user's effective authorization context in one tenant (Phase 2, §4.3).
 * <p>
 * The tenant's policy version is read <b>first</b>, then the user, tenant and grants, all in one
 * {@code REPEATABLE READ} transaction: the first read fixes the snapshot, so the grants are never newer than the
 * version they are returned with. (Writers increment the version in the same transaction as their change.)
 * <p>
 * Effective permissions = the union, over the user's non-deleted roles <b>of the same tenant</b>, of the active
 * tenant-scope catalog codes granted to those roles. A role of another tenant, a deleted role, a legacy or unknown code
 * and a platform permission all count for nothing. An inactive user or tenant gets no permissions at all.
 */
@Service
public class AuthorizationContextService {

    /** Codes only: no names, e-mail addresses or other personal data. */
    public record AuthorizationContext(String tenantId, String userId, long version, boolean userActive,
                                       boolean tenantActive, List<String> permissions, List<String> roles) {
    }

    private final JdbcTemplate jdbc;
    private final PolicyVersionService versions;

    public AuthorizationContextService(JdbcTemplate jdbc, PolicyVersionService versions) {
        this.jdbc = jdbc;
        this.versions = versions;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public AuthorizationContext contextFor(String userId, String tenantId) {
        long version = versions.current(tenantId);

        boolean tenantActive = exists(
                "SELECT COUNT(*) FROM tenants WHERE Id = ? AND UPPER(Status) = 'ACTIVE' AND IsDeleted = FALSE", tenantId);
        boolean userActive = exists(
                "SELECT COUNT(*) FROM Users WHERE Id = ? AND TenantId = ? AND IsDeleted = FALSE AND IsEnabled = TRUE "
                        + "AND IsLocked = FALSE", userId, tenantId);
        if (!tenantActive || !userActive) {
            return new AuthorizationContext(tenantId, userId, version, userActive, tenantActive, List.of(), List.of());
        }

        // Decision (Phase 3): the ADMIN system role of an ordinary tenant holds every active tenant-scope permission.
        // A platform tenant's administrators get no business permissions (D14).
        boolean systemAdmin = exists(
                "SELECT COUNT(*) FROM UserRoles ur JOIN roles r ON r.Id = ur.RoleId JOIN tenants t ON t.Id = r.TenantId "
                        + "WHERE ur.UserId = ? AND r.TenantId = ? AND r.IsDeleted = FALSE AND r.IsSystem = TRUE "
                        + "AND r.Code = 'ADMIN' AND t.IsPlatform = FALSE", userId, tenantId);

        List<String> roles = jdbc.queryForList(
                "SELECT DISTINCT r.Code FROM UserRoles ur JOIN roles r ON r.Id = ur.RoleId "
                        + "WHERE ur.UserId = ? AND r.TenantId = ? AND r.IsDeleted = FALSE ORDER BY r.Code",
                String.class, userId, tenantId);
        List<String> permissions = systemAdmin ? allTenantPermissions() : jdbc.queryForList(
                "SELECT DISTINCT p.Code FROM UserRoles ur "
                        + "JOIN roles r ON r.Id = ur.RoleId "
                        + "JOIN RolePermissions rp ON rp.RoleId = r.Id "
                        + "JOIN Permissions p ON p.Id = rp.PermissionId "
                        + "WHERE ur.UserId = ? AND r.TenantId = ? AND r.IsDeleted = FALSE "
                        + "AND p.IsActive = TRUE AND p.IsDeleted = FALSE AND p.Scope = 'TENANT' ORDER BY p.Code",
                String.class, userId, tenantId);
        return new AuthorizationContext(tenantId, userId, version, true, true, permissions, roles);
    }

    /**
     * The ids of the users of the tenant whose permissions, as {@link #contextFor} computes them, include
     * {@code permission} <b>and</b> its module's access permission (an action counts only with its module access):
     * the people the permission matrix lets do it. Same rules as {@code contextFor}: active user (enabled, not locked,
     * not deleted) of an active tenant, grants only through non-deleted roles of that tenant and active tenant-scope
     * codes. Holders of the ADMIN system role (who hold everything without explicit grants) count only with
     * {@code includeAdministrators}; without it, an administrator is listed only through explicit grants.
     * <p>
     * Keep this query and {@code contextFor} in step: they are the one definition of "holds a permission".
     */
    @Transactional(readOnly = true)
    public List<String> holdersOf(String tenantId, String permission, boolean includeAdministrators) {
        int separator = permission.indexOf('.');
        if (separator <= 0) {
            return List.of();
        }
        String moduleAccess = permission.substring(0, separator) + ".ACCESS";
        if (!exists("SELECT COUNT(*) FROM tenants WHERE Id = ? AND UPPER(Status) = 'ACTIVE' AND IsDeleted = FALSE", tenantId)) {
            return List.of();
        }

        String grant = "EXISTS (SELECT 1 FROM UserRoles ur JOIN roles r ON r.Id = ur.RoleId "
                + "JOIN RolePermissions rp ON rp.RoleId = r.Id JOIN Permissions p ON p.Id = rp.PermissionId "
                + "WHERE ur.UserId = u.Id AND r.TenantId = u.TenantId AND r.IsDeleted = FALSE "
                + "AND p.IsActive = TRUE AND p.IsDeleted = FALSE AND p.Scope = 'TENANT' AND p.Code = ?)";
        String active = "EXISTS (SELECT 1 FROM Permissions p WHERE p.Code = ? AND p.IsActive = TRUE AND p.IsDeleted = FALSE "
                + "AND p.Scope = 'TENANT')";
        String systemAdmin = "EXISTS (SELECT 1 FROM UserRoles ur JOIN roles r ON r.Id = ur.RoleId JOIN tenants t ON t.Id = r.TenantId "
                + "WHERE ur.UserId = u.Id AND r.TenantId = u.TenantId AND r.IsDeleted = FALSE AND r.IsSystem = TRUE "
                + "AND r.Code = 'ADMIN' AND t.IsPlatform = FALSE)";

        return jdbc.queryForList(
                "SELECT u.Id FROM Users u "
                        + "WHERE u.TenantId = ? AND u.IsDeleted = FALSE AND u.IsEnabled = TRUE AND u.IsLocked = FALSE "
                        + "AND ((" + grant + " AND " + grant + ") "
                        + "OR (? = TRUE AND " + systemAdmin + " AND " + active + " AND " + active + ")) "
                        + "ORDER BY u.Username",
                String.class, tenantId, permission, moduleAccess, includeAdministrators, permission, moduleAccess);
    }

    /** Every active tenant-scope catalog code, in code order. */
    @Transactional(readOnly = true)
    public List<String> allTenantPermissions() {
        return jdbc.queryForList("SELECT Code FROM Permissions WHERE IsActive = TRUE AND IsDeleted = FALSE "
                + "AND Scope = 'TENANT' ORDER BY Code", String.class);
    }

    private boolean exists(String sql, Object... args) {
        Integer count = jdbc.queryForObject(sql, Integer.class, args);
        return count != null && count > 0;
    }
}
