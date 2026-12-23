package com.identity.auth.infrastructure.security.authz;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.EntityManager;

/**
 * The user directory the business API reads through the internal API (instead of the Auth tables): who a user is,
 * who belongs to a tenant, who holds a role or a permission, and the tenant's organization units. Everything is limited to one
 * tenant. Only what the business API needs to address people is returned (id, username, e-mail, names), never
 * credentials or status flags. The queries select columns only, so no user entity (and none of its roles) is loaded.
 */
@Service
public class DirectoryService {

    /** One user, as the business API's directory needs it. */
    public record DirectoryEntry(String id, String username, String email, String firstName, String lastName) {
    }

    /** One role of the tenant (announcements can be addressed to its holders). */
    public record DirectoryRole(String code, String name) {
    }

    /** One unit of the tenant (HR extension): what the business API references and shows. */
    public record DirectoryOrgUnit(String id, String code, String name, boolean active, String parentId, String typeName, boolean canOwnData) {
    }

    private static final String COLUMNS = "SELECT DISTINCT u.id, u.username, u.email, u.firstName, u.lastName FROM UserAccountEntity u ";
    /** Enabled, not deleted users of the tenant: the people notifications and lists are about. */
    private static final String ENABLED = "u.tenantId = :tenant AND u.isDeleted = false AND u.isEnabled = true";

    private final EntityManager entityManager;
    private final AuthorizationContextService contexts;

    public DirectoryService(EntityManager entityManager, AuthorizationContextService contexts) {
        this.entityManager = entityManager;
        this.contexts = contexts;
    }

    /** Every enabled user of the tenant, by username. */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> users(String tenantId) {
        return entries(entityManager.createQuery(COLUMNS + "WHERE " + ENABLED + " ORDER BY u.username", Object[].class)
                .setParameter("tenant", tenantId).getResultList());
    }

    /** A user of the tenant, also when disabled (a notification about their own month still reaches them); not when deleted. */
    @Transactional(readOnly = true)
    public Optional<DirectoryEntry> user(String tenantId, String userId) {
        return entries(entityManager.createQuery(COLUMNS + "WHERE u.tenantId = :tenant AND u.id = :id AND u.isDeleted = false",
                        Object[].class)
                .setParameter("tenant", tenantId).setParameter("id", userId).getResultList())
                .stream().findFirst();
    }

    /** The enabled users among {@code ids} that belong to the tenant (ids of other tenants are ignored). */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersByIds(String tenantId, Collection<String> ids) {
        if (ids.isEmpty()) {
            return List.of();
        }
        return entries(entityManager.createQuery(COLUMNS + "WHERE " + ENABLED + " AND u.id IN :ids ORDER BY u.username",
                        Object[].class)
                .setParameter("tenant", tenantId).setParameter("ids", ids).getResultList());
    }

    /** Enabled users of the tenant holding at least one of the role codes (through a non-deleted role of the tenant). */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersWithRoles(String tenantId, Collection<String> roleCodes) {
        if (roleCodes.isEmpty()) {
            return List.of();
        }
        return entries(entityManager.createQuery(COLUMNS + "JOIN u.roles r WHERE " + ENABLED
                        + " AND r.tenantId = u.tenantId AND r.isDeleted = false AND r.code IN :codes ORDER BY u.username",
                        Object[].class)
                .setParameter("tenant", tenantId).setParameter("codes", roleCodes).getResultList());
    }

    /**
     * Users the permission matrix lets do {@code permission}, tenant-wide or, with {@code orgUnitId}, in that unit;
     * the rule is {@link AuthorizationContextService#holdersOf}.
     */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersWithPermission(String tenantId, String permission, boolean includeAdministrators,
                                                    String orgUnitId) {
        return usersByIds(tenantId, contexts.holdersOf(tenantId, permission, includeAdministrators, orgUnitId));
    }

    /** The tenant's non-deleted roles, by name. */
    @Transactional(readOnly = true)
    public List<DirectoryRole> roles(String tenantId) {
        return entityManager.createQuery("SELECT r.code, r.name FROM RoleEntity r "
                        + "WHERE r.tenantId = :tenant AND r.isDeleted = false ORDER BY r.name", Object[].class)
                .setParameter("tenant", tenantId).getResultList().stream()
                .map(row -> new DirectoryRole((String) row[0], (String) row[1]))
                .toList();
    }

    /** The tenant's non-deleted organization units, active or not (a class may still reference an inactive one), by code. */
    @Transactional(readOnly = true)
    public List<DirectoryOrgUnit> orgUnits(String tenantId) {
        return entityManager.createQuery("SELECT c.id, c.code, c.name, c.status, c.parentId, t.name, t.canOwnData FROM OrgUnitEntity c LEFT JOIN OrgUnitTypeEntity t ON t.id = c.typeId "
                        + "WHERE c.tenantId = :tenant AND c.isDeleted = false ORDER BY c.code", Object[].class)
                .setParameter("tenant", tenantId).getResultList().stream()
                .map(row -> new DirectoryOrgUnit((String) row[0], (String) row[1], (String) row[2], "ACTIVE".equals(row[3]), (String) row[4], row[5] == null ? "" : (String) row[5], Boolean.TRUE.equals(row[6])))
                .toList();
    }

    private static List<DirectoryEntry> entries(List<Object[]> rows) {
        return rows.stream()
                .map(row -> new DirectoryEntry((String) row[0], (String) row[1], (String) row[2], (String) row[3], (String) row[4]))
                .toList();
    }
}
