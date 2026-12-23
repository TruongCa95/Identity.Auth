package com.identity.auth.infrastructure.security.authz;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

/**
 * A user's effective authorization context in one tenant (Phase 2, §4.3; organization units: HR extension Phase 1).
 * <p>
 * The tenant's policy version is read <b>first</b>, then the user, tenant and grants, all in one
 * {@code REPEATABLE READ} transaction: the first read fixes the snapshot, so the grants are never newer than the
 * version they are returned with. (Writers increment the version in the same transaction as their change.) The
 * queries select codes and ids only (no entities are loaded), so nothing comes from the persistence context.
 * <p>
 * Tenant-wide permissions = the union, over the user's non-deleted roles <b>of the same tenant</b> held tenant-wide
 * ({@code UserRoles}), of the active tenant-scope catalog codes granted to those roles. A role of another tenant, a
 * deleted role, a legacy or unknown code and a platform permission all count for nothing. An inactive user or tenant
 * gets no permissions at all.
 * <p>
 * Unit permissions: a role held in an active unit ({@code UserUnitRoles}) grants its unit-scopable codes in that unit
 * and in every active unit below it. Per unit the codes are the union over everything that reaches it, minus what the
 * user already holds tenant-wide; a code held in one unit is never mixed into another (a person in two departments
 * sees each one's data only through the role held there). The ADMIN system role counts only tenant-wide.
 */
@Service
public class AuthorizationContextService {

    /**
     * Codes and ids only: no names, e-mail addresses or other personal data.
     *
     * @param unitPermissions unit id → the codes held only in that unit, below ones included (never empty lists)
     */
    public record AuthorizationContext(String tenantId, String userId, long version, boolean userActive,
                                       boolean tenantActive, List<String> permissions, List<String> roles,
                                       Map<String, List<String>> unitPermissions) {
    }

    /** A grantable code: active, catalog, tenant scope. */
    private static final String GRANTABLE = "p.active = true AND p.isDeleted = false AND p.scope = 'TENANT'";

    /**
     * Roles held in an active unit of the tenant, other than the ADMIN system role, with the unit-scopable codes they
     * grant. The unit a role reaches below its own is decided afterwards, on the tenant's tree.
     */
    private static final String UNIT_ROLE_FROM = "UserUnitRoleEntity ucr, RoleEntity r JOIN r.permissions p, OrgUnitEntity c";
    private static final String UNIT_ROLE_COUNTS = "r.id = ucr.roleId AND c.id = ucr.orgUnitId "
            + "AND r.tenantId = %1$s AND c.tenantId = %1$s AND r.isDeleted = false "
            + "AND NOT (r.system = true AND r.code = 'ADMIN') AND c.isDeleted = false AND c.status = 'ACTIVE' "
            + "AND " + GRANTABLE + " AND p.unitScopable = true";

    private static final String SYSTEM_ADMIN = "EXISTS (SELECT 1 FROM UserAccountEntity sa JOIN sa.roles r, TenantEntity t "
            + "WHERE sa.id = %1$s AND t.id = r.tenantId AND r.tenantId = %2$s AND r.isDeleted = false "
            + "AND r.system = true AND r.code = 'ADMIN' AND t.platform = false)";

    private final EntityManager entityManager;
    private final PolicyVersionService versions;

    public AuthorizationContextService(EntityManager entityManager, PolicyVersionService versions) {
        this.entityManager = entityManager;
        this.versions = versions;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public AuthorizationContext contextFor(String userId, String tenantId) {
        long version = versions.current(tenantId);

        boolean tenantActive = count("SELECT COUNT(t) FROM TenantEntity t "
                + "WHERE t.id = :tenant AND UPPER(t.status) = 'ACTIVE' AND t.isDeleted = false", tenantId, null) > 0;
        boolean userActive = count("SELECT COUNT(u) FROM UserAccountEntity u WHERE u.id = :user AND u.tenantId = :tenant "
                + "AND u.isDeleted = false AND u.isEnabled = true AND u.isLocked = false", tenantId, userId) > 0;
        if (!tenantActive || !userActive) {
            return new AuthorizationContext(tenantId, userId, version, userActive, tenantActive, List.of(), List.of(), Map.of());
        }

        // Decision (Phase 3): the ADMIN system role of an ordinary tenant holds every active tenant-scope permission.
        // A platform tenant's administrators get no business permissions (D14).
        boolean systemAdmin = count("SELECT COUNT(u) FROM UserAccountEntity u WHERE u.id = :user AND "
                + SYSTEM_ADMIN.formatted("u.id", ":tenant"), tenantId, userId) > 0;

        List<String> roles = strings("SELECT DISTINCT r.code FROM UserAccountEntity u JOIN u.roles r "
                + "WHERE u.id = :user AND r.tenantId = :tenant AND r.isDeleted = false ORDER BY r.code", tenantId, userId);
        List<String> permissions = systemAdmin ? allTenantPermissions() : strings(
                "SELECT DISTINCT p.code FROM UserAccountEntity u JOIN u.roles r JOIN r.permissions p "
                        + "WHERE u.id = :user AND r.tenantId = :tenant AND r.isDeleted = false AND " + GRANTABLE
                        + " ORDER BY p.code", tenantId, userId);
        return new AuthorizationContext(tenantId, userId, version, true, true, permissions, roles,
                unitPermissions(userId, tenantId, new HashSet<>(permissions)));
    }

    /** The tenant's organization tree (deleted units left out). */
    @Transactional(readOnly = true)
    public OrgUnitTree treeOf(String tenantId) {
        Map<String, String> parentOf = new HashMap<>();
        for (Object[] row : entityManager.createQuery("SELECT u.id, u.parentId FROM OrgUnitEntity u "
                        + "WHERE u.tenantId = :tenant AND u.isDeleted = false", Object[].class)
                .setParameter("tenant", tenantId).getResultList()) {
            parentOf.put((String) row[0], (String) row[1]);
        }
        return new OrgUnitTree(parentOf);
    }

    /** The ids of the tenant's active units. */
    private Set<String> activeUnits(String tenantId) {
        return new HashSet<>(entityManager.createQuery("SELECT u.id FROM OrgUnitEntity u WHERE u.tenantId = :tenant "
                + "AND u.isDeleted = false AND u.status = 'ACTIVE'", String.class).setParameter("tenant", tenantId).getResultList());
    }

    /** Unit id → codes held in that unit (directly or from above) and not already tenant-wide; empty units are left out. */
    private Map<String, List<String>> unitPermissions(String userId, String tenantId, Set<String> tenantWide) {
        List<Object[]> assigned = entityManager.createQuery("SELECT DISTINCT ucr.orgUnitId, p.code FROM " + UNIT_ROLE_FROM
                        + " WHERE ucr.userId = :user AND " + UNIT_ROLE_COUNTS.formatted(":tenant"), Object[].class)
                .setParameter("user", userId)
                .setParameter("tenant", tenantId)
                .getResultList();
        if (assigned.isEmpty()) return Map.of();

        OrgUnitTree tree = treeOf(tenantId);
        Set<String> active = activeUnits(tenantId);
        Map<String, Set<String>> byUnit = new LinkedHashMap<>();
        for (Object[] row : assigned) {
            String code = (String) row[1];
            if (tenantWide.contains(code)) continue;
            for (String unit : tree.selfAndDescendants((String) row[0])) {
                if (active.contains(unit)) byUnit.computeIfAbsent(unit, k -> new TreeSet<>()).add(code);
            }
        }
        Map<String, List<String>> result = new LinkedHashMap<>();
        byUnit.forEach((unit, codes) -> result.put(unit, List.copyOf(codes)));
        return Map.copyOf(result);
    }

    /** Tenant-wide holders only: {@link #holdersOf(String, String, boolean, String)} without a unit. */
    @Transactional(readOnly = true)
    public List<String> holdersOf(String tenantId, String permission, boolean includeAdministrators) {
        return holdersOf(tenantId, permission, includeAdministrators, null);
    }

    /**
     * The ids of the users of the tenant whose permissions, as {@link #contextFor} computes them, include
     * {@code permission} <b>and</b> its module's access permission (an action counts only with its module access):
     * the people the permission matrix lets do it. Same rules as {@code contextFor}: active user (enabled, not locked,
     * not deleted) of an active tenant, grants only through non-deleted roles of that tenant and active tenant-scope
     * codes. Holders of the ADMIN system role (who hold everything without explicit grants) count only with
     * {@code includeAdministrators}; without it, an administrator is listed only through explicit grants.
     * <p>
     * With {@code orgUnitId}, a code also counts when it is held in that unit: through a role held in the unit itself or in
     * any unit above it (each of the two codes either tenant-wide or in the unit), as {@code contextFor} computes unit
     * permissions. A unit that is not an active unit of the tenant has no holders but the tenant-wide ones.
     * <p>
     * Keep this query and {@code contextFor} in step: they are the one definition of "holds a permission".
     */
    @Transactional(readOnly = true)
    public List<String> holdersOf(String tenantId, String permission, boolean includeAdministrators, String orgUnitId) {
        int separator = permission.indexOf('.');
        if (separator <= 0) {
            return List.of();
        }
        String moduleAccess = permission.substring(0, separator) + ".ACCESS";
        if (count("SELECT COUNT(t) FROM TenantEntity t "
                + "WHERE t.id = :tenant AND UPPER(t.status) = 'ACTIVE' AND t.isDeleted = false", tenantId, null) == 0) {
            return List.of();
        }

        // The units whose roles reach orgUnitId: itself and everything above it (only when the unit itself is active).
        Set<String> reaching = Set.of();
        if (orgUnitId != null && activeUnits(tenantId).contains(orgUnitId)) {
            reaching = treeOf(tenantId).selfAndAncestors(orgUnitId);
        }
        boolean inUnit = !reaching.isEmpty();

        String holds = "(" + holdsCode(":permission", inUnit) + " AND " + holdsCode(":access", inUnit) + ")";
        String administrator = includeAdministrators
                ? " OR (" + SYSTEM_ADMIN.formatted("u.id", "u.tenantId") + " AND " + active(":permission") + " AND "
                        + active(":access") + ")"
                : "";
        TypedQuery<String> query = entityManager.createQuery("SELECT u.id FROM UserAccountEntity u "
                        + "WHERE u.tenantId = :tenant AND u.isDeleted = false AND u.isEnabled = true AND u.isLocked = false "
                        + "AND (" + holds + administrator + ") ORDER BY u.username", String.class)
                .setParameter("tenant", tenantId)
                .setParameter("permission", permission)
                .setParameter("access", moduleAccess);
        if (inUnit) {
            query.setParameter("reaching", reaching);
        }
        return query.getResultList();
    }

    /** Every active tenant-scope catalog code, in code order. */
    @Transactional(readOnly = true)
    public List<String> allTenantPermissions() {
        return entityManager.createQuery("SELECT p.code FROM PermissionEntity p WHERE " + GRANTABLE + " ORDER BY p.code",
                String.class).getResultList();
    }

    /** Active tenant-scope catalog codes that can count when a role is held in one unit. */
    @Transactional(readOnly = true)
    public Set<String> unitScopablePermissions() {
        return new HashSet<>(entityManager.createQuery("SELECT p.code FROM PermissionEntity p WHERE " + GRANTABLE
                + " AND p.unitScopable = true", String.class).getResultList());
    }

    /** User {@code u} holds the code tenant-wide, or (with a unit) through a role held in one of {@code :reaching}. */
    private static String holdsCode(String code, boolean withUnit) {
        String tenantWide = "EXISTS (SELECT 1 FROM UserAccountEntity g JOIN g.roles r JOIN r.permissions p "
                + "WHERE g.id = u.id AND r.tenantId = u.tenantId AND r.isDeleted = false AND " + GRANTABLE
                + " AND p.code = " + code + ")";
        if (!withUnit) {
            return tenantWide;
        }
        String inUnit = "EXISTS (SELECT 1 FROM " + UNIT_ROLE_FROM + " WHERE ucr.userId = u.id AND ucr.orgUnitId IN :reaching AND "
                + UNIT_ROLE_COUNTS.formatted("u.tenantId") + " AND p.code = " + code + ")";
        return "(" + tenantWide + " OR " + inUnit + ")";
    }

    private static String active(String code) {
        return "EXISTS (SELECT 1 FROM PermissionEntity a WHERE a.code = " + code
                + " AND a.active = true AND a.isDeleted = false AND a.scope = 'TENANT')";
    }

    private long count(String jpql, String tenantId, String userId) {
        TypedQuery<Long> query = entityManager.createQuery(jpql, Long.class).setParameter("tenant", tenantId);
        if (userId != null) {
            query.setParameter("user", userId);
        }
        return query.getSingleResult();
    }

    private List<String> strings(String jpql, String tenantId, String userId) {
        return entityManager.createQuery(jpql, String.class)
                .setParameter("tenant", tenantId)
                .setParameter("user", userId)
                .getResultList();
    }
}
