package com.identity.auth.infrastructure.security.authz;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.infrastructure.persistence.entity.PermissionAuditLogEntity;
import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionAuditLogRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.security.CurrentUserAccess;

import jakarta.persistence.EntityManager;

/**
 * Tenant role administration (Phase 3). Every change:
 * <ol>
 *   <li>locks the tenant's policy version and, when the caller says which version it edited, refuses a stale edit
 *       (409);</li>
 *   <li>passes the escalation guard (D15): an administrator can grant or revoke only permissions they hold
 *       themselves, can assign or remove only roles whose permissions they hold, and can act only on users no more
 *       powerful than themselves. Platform permissions and inactive or unknown codes are never grantable;</li>
 *   <li>keeps the tenant's ADMIN system role intact (never edited or deleted), and keeps at least one active
 *       administrator once the tenant has one;</li>
 *   <li>increments the policy version and writes an audit row in the same transaction.</li>
 * </ol>
 * A refused attempt is logged with the actor, the action and the reason, never with the request body.
 */
@Service
public class RoleAdministrationService {

    private static final Logger log = LoggerFactory.getLogger(RoleAdministrationService.class);
    private static final Pattern ROLE_CODE = Pattern.compile("^[A-Z][A-Z0-9_]{1,49}$");
    public static final String ADMIN = "ADMIN";

    /** The administrator making the change, with their effective permissions. */
    public record Actor(String userId, String tenantId, Set<String> permissions) {
    }

    public record PermissionView(String code, String kind, boolean highRisk, String description) {
    }

    public record ModuleView(String code, String name, List<PermissionView> permissions) {
    }

    /** @param system the tenant's ADMIN role: holds everything, never edited or deleted */
    public record RoleView(String id, String code, String name, String description, boolean system,
                           List<String> permissions, long members) {
    }

    /** Everything the permission-matrix screen needs, under one policy version. */
    public record Matrix(long policyVersion, List<ModuleView> modules, List<RoleView> roles, List<String> grantable) {
    }

    public record AuditView(String id, String actorUserId, String action, String targetType, String targetId,
                            String details, long policyVersion, String createdAt) {
    }

    private final CurrentUserAccess access;
    private final AuthorizationContextService contexts;
    private final PolicyVersionService versions;
    private final CatalogSynchronizer catalog;
    private final SpringDataRoleRepository roles;
    private final SpringDataPermissionRepository permissions;
    private final SpringDataPermissionAuditLogRepository audit;
    private final EntityManager entityManager;

    public RoleAdministrationService(CurrentUserAccess access, AuthorizationContextService contexts,
                                     PolicyVersionService versions, CatalogSynchronizer catalog,
                                     SpringDataRoleRepository roles, SpringDataPermissionRepository permissions,
                                     SpringDataPermissionAuditLogRepository audit, EntityManager entityManager) {
        this.access = access;
        this.contexts = contexts;
        this.versions = versions;
        this.catalog = catalog;
        this.roles = roles;
        this.permissions = permissions;
        this.audit = audit;
        this.entityManager = entityManager;
    }

    // ------------------------------------------------------------------ the actor

    /** The signed-in administrator and what they hold now (read from the database, never from the token). */
    @Transactional(readOnly = true)
    public Actor actor() {
        UserAccountEntity user = access.currentUser().orElseThrow(() -> new AccessDeniedException("Authentication required"));
        var context = contexts.contextFor(user.getId(), user.getTenantId());
        return new Actor(user.getId(), user.getTenantId(), Set.copyOf(context.permissions()));
    }

    // ------------------------------------------------------------------ the matrix

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Matrix matrix() {
        Actor actor = actor();
        long version = versions.current(actor.tenantId());
        Set<String> grantable = grantableCodes();

        Map<String, List<PermissionView>> byModule = new LinkedHashMap<>();
        catalog.catalog().moduleNames().keySet().forEach(m -> byModule.put(m, new ArrayList<>()));
        catalog.catalog().entries().values().stream()
                .filter(e -> grantable.contains(e.code()))
                .sorted(Comparator.comparing((PermissionCatalog.Entry e) -> !"ACCESS".equals(e.kind()))
                        .thenComparing(PermissionCatalog.Entry::code))
                .forEach(e -> byModule.computeIfAbsent(e.moduleCode(), k -> new ArrayList<>())
                        .add(new PermissionView(e.code(), e.kind(), e.highRisk(), e.description())));
        List<ModuleView> modules = byModule.entrySet().stream()
                .filter(m -> !m.getValue().isEmpty())
                .map(m -> new ModuleView(m.getKey(), catalog.catalog().moduleNames().getOrDefault(m.getKey(), m.getKey()), m.getValue()))
                .toList();

        List<RoleView> roleViews = roles.findByTenantIdAndIsDeletedFalse(actor.tenantId()).stream()
                .sorted(Comparator.comparing((RoleEntity r) -> !isAdministratorRole(r)).thenComparing(RoleEntity::getCode))
                .map(this::view)
                .toList();

        List<String> mine = actor.permissions().stream().filter(grantable::contains).sorted().toList();
        return new Matrix(version, modules, roleViews, mine);
    }

    /** Whether the signed-in user is a platform administrator (decides which area the frontend opens). */
    @Transactional(readOnly = true)
    public boolean isPlatformAdministrator() {
        return access.isSystemAdmin();
    }

    /** The actor's effective permissions of the Auth service's own modules (an action only with its module access). */
    @Transactional(readOnly = true)
    public List<String> myAdministrationPermissions() {
        Actor actor = actor();
        Set<String> own = com.identity.auth.infrastructure.security.catalog.AuthServiceCatalog.MODULES.stream()
                .map(m -> m.code()).collect(Collectors.toSet());
        return actor.permissions().stream()
                .filter(code -> {
                    PermissionCatalog.Entry e = catalog.catalog().entries().get(code);
                    return e != null && own.contains(e.moduleCode())
                            && ("ACCESS".equals(e.kind()) || actor.permissions().contains(e.moduleCode() + ".ACCESS"));
                })
                .sorted().toList();
    }

    @Transactional(readOnly = true)
    public List<AuditView> recentAudit(int limit) {
        Actor actor = actor();
        return audit.findByTenantIdOrderByCreatedAtDesc(actor.tenantId(), PageRequest.of(0, Math.max(1, Math.min(limit, 200))))
                .stream()
                .map(a -> new AuditView(a.getId(), a.getActorUserId(), a.getAction(), a.getTargetType(), a.getTargetId(),
                        a.getDetails(), a.getPolicyVersion(), a.getCreatedAt().toString()))
                .toList();
    }

    // ------------------------------------------------------------------ role changes

    @Transactional
    public RoleView createRole(String code, String name, String description, Collection<String> codes, Long expectedVersion) {
        Actor actor = actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);

        String normalized = code == null ? "" : code.trim().toUpperCase();
        if (!ROLE_CODE.matcher(normalized).matches()) {
            throw new IllegalArgumentException("Role code must be 2-50 characters: A-Z, 0-9 and _, starting with a letter");
        }
        if (CurrentUserAccess.isReservedRoleCode(normalized) || ADMIN.equals(normalized)) {
            refuse(actor, "ROLE_CREATE", "reserved role code");
            throw new SecurityException("This role cannot be created by a tenant administrator");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Role Name is required");
        }
        if (roles.findByTenantIdAndCode(actor.tenantId(), normalized).isPresent()) {
            throw new IllegalArgumentException("Role with code '" + normalized + "' already exists in this tenant");
        }
        Set<String> requested = requireGrantable(codes == null ? List.of() : codes);
        guardChange(actor, "ROLE_CREATE", requested);

        RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), actor.tenantId(), normalized, name.trim());
        role.setDescription(description);
        role.getPermissions().addAll(permissionsFor(requested));
        roles.save(role);
        long version = commit(actor, "ROLE_CREATE", "ROLE", role.getId(), "code=" + normalized + " grant=" + sorted(requested));
        log.info("Role {} created in tenant {} by {} (policy version {}).", normalized, actor.tenantId(), actor.userId(), version);
        return view(role);
    }

    /** Replaces the role's catalog permissions (legacy codes it may still hold stay, inert). */
    @Transactional
    public RoleView setRolePermissions(String roleId, Collection<String> codes, Long expectedVersion) {
        Actor actor = actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        RoleEntity role = editableRole(actor, roleId, "ROLE_PERMISSIONS_SET");
        String change = applyPermissions(actor, role, codes == null ? List.of() : codes);
        if (change != null) {
            roles.save(role);
            long version = commit(actor, "ROLE_PERMISSIONS_SET", "ROLE", role.getId(), "role=" + role.getCode() + " " + change);
            log.info("Permissions of role {} in tenant {} changed by {} (policy version {}).", role.getCode(), actor.tenantId(), actor.userId(), version);
        }
        return view(role);
    }

    /** Name and description, and the permissions when {@code codes} is given (the older role editor): one change. */
    @Transactional
    public RoleView updateRole(String roleId, String name, String description, Collection<String> codes, Long expectedVersion) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Role Name is required");
        }
        Actor actor = actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        RoleEntity role = editableRole(actor, roleId, "ROLE_UPDATE");
        List<String> changes = new ArrayList<>();
        if (codes != null) {
            String permissionChange = applyPermissions(actor, role, codes);
            if (permissionChange != null) changes.add(permissionChange);
        }
        if (!name.trim().equals(role.getName()) || !java.util.Objects.equals(description, role.getDescription())) {
            role.setName(name.trim());
            role.setDescription(description);
            changes.add("renamed");
        }
        if (!changes.isEmpty()) {
            roles.save(role);
            commit(actor, "ROLE_UPDATE", "ROLE", role.getId(), "role=" + role.getCode() + " " + String.join(" ", changes));
        }
        return view(role);
    }

    /** Applies the requested catalog codes to the role after the guard; null when nothing changes. */
    private String applyPermissions(Actor actor, RoleEntity role, Collection<String> codes) {
        Set<String> requested = requireGrantable(codes);
        Set<String> before = catalogCodesOf(role);
        Set<String> added = new TreeSet<>(requested);
        added.removeAll(before);
        Set<String> removed = new TreeSet<>(before);
        removed.removeAll(requested);
        Set<String> changed = new HashSet<>(added);
        changed.addAll(removed);
        guardChange(actor, "ROLE_PERMISSIONS_SET", changed);
        if (changed.isEmpty()) {
            return null;
        }
        Set<String> grantable = grantableCodes();
        role.getPermissions().removeIf(p -> grantable.contains(p.getCode()) && !requested.contains(p.getCode()));
        role.getPermissions().addAll(permissionsFor(added));
        return "added=" + added + " removed=" + removed;
    }

    /** Soft-deletes a role nobody holds. */
    @Transactional
    public void deleteRole(String roleId, Long expectedVersion) {
        Actor actor = actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        RoleEntity role = editableRole(actor, roleId, "ROLE_DELETE");
        if (members(role.getId()) > 0) {
            throw new IllegalArgumentException("Remove this role from every user before deleting it");
        }
        guardChange(actor, "ROLE_DELETE", catalogCodesOf(role));
        role.setDeleted(true);
        roles.save(role);
        commit(actor, "ROLE_DELETE", "ROLE", role.getId(), "role=" + role.getCode());
    }

    // ------------------------------------------------------------------ guards used by user administration

    /** The target user must be no more powerful than the actor (else e.g. a password reset would be a takeover). */
    public void ensureCanManageUser(Actor actor, UserAccountEntity target, String action) {
        if (!actor.tenantId().equals(target.getTenantId())) {
            refuse(actor, action, "user of another tenant");
            throw new SecurityException("Unauthorized to modify user from another tenant");
        }
        var targetContext = contexts.contextFor(target.getId(), target.getTenantId());
        Set<String> theirs = new HashSet<>(targetContext.permissions());
        target.getRoles().stream().filter(r -> !r.isDeleted()).forEach(r -> theirs.addAll(effectiveCodesOf(r)));
        theirs.removeAll(actor.permissions());
        if (!theirs.isEmpty()) {
            refuse(actor, action, "target holds permissions the actor does not");
            throw new SecurityException("You cannot manage a user who holds permissions you do not have");
        }
        // Held in a unit: the actor must hold it tenant-wide or in that same unit (HR extension).
        if (!targetContext.unitPermissions().isEmpty()) {
            var mine = contexts.contextFor(actor.userId(), actor.tenantId()).unitPermissions();
            for (var unit : targetContext.unitPermissions().entrySet()) {
                Set<String> missing = new HashSet<>(unit.getValue());
                missing.removeAll(actor.permissions());
                missing.removeAll(mine.getOrDefault(unit.getKey(), List.of()));
                if (!missing.isEmpty()) {
                    refuse(actor, action, "target holds unit permissions the actor does not");
                    throw new SecurityException("You cannot manage a user who holds permissions you do not have");
                }
            }
        }
    }

    /** The catalog codes a role grants (every tenant permission for the ADMIN system role). */
    public Set<String> codesOf(RoleEntity role) {
        return effectiveCodesOf(role);
    }

    /** Assigning or removing a role needs every permission of that role. */
    public void ensureCanAssign(Actor actor, Set<RoleEntity> before, Set<RoleEntity> after, String action) {
        Set<String> beforeIds = before.stream().map(RoleEntity::getId).collect(Collectors.toSet());
        Set<String> afterIds = after.stream().map(RoleEntity::getId).collect(Collectors.toSet());
        for (RoleEntity role : after) {
            if (!role.getTenantId().equals(actor.tenantId()) || role.isDeleted()) {
                refuse(actor, action, "role of another tenant or deleted");
                throw new SecurityException("This role cannot be assigned");
            }
        }
        List<RoleEntity> changed = new ArrayList<>();
        after.stream().filter(r -> !beforeIds.contains(r.getId())).forEach(changed::add);
        before.stream().filter(r -> !afterIds.contains(r.getId())).forEach(changed::add);
        for (RoleEntity role : changed) {
            Set<String> missing = new HashSet<>(effectiveCodesOf(role));
            missing.removeAll(actor.permissions());
            if (!missing.isEmpty()) {
                refuse(actor, action, "role " + role.getCode() + " holds permissions the actor does not");
                throw new SecurityException("You cannot assign or remove a role that holds permissions you do not have");
            }
        }
    }

    /** Number of active users of the tenant holding the ADMIN system role (after pending changes are flushed). */
    public long activeAdministrators(String tenantId) {
        entityManager.flush();
        return entityManager.createQuery("SELECT COUNT(DISTINCT u.id) FROM UserAccountEntity u JOIN u.roles r "
                        + "WHERE u.tenantId = :tenant AND u.isDeleted = false AND u.isEnabled = true AND u.isLocked = false "
                        + "AND r.tenantId = u.tenantId AND r.system = true AND r.code = 'ADMIN' AND r.isDeleted = false", Long.class)
                .setParameter("tenant", tenantId)
                .getSingleResult();
    }

    /** Refuses a change that would leave a tenant that had an administrator without one. */
    public void ensureAdministratorRemains(Actor actor, long before, String action) {
        if (before > 0 && activeAdministrators(actor.tenantId()) == 0) {
            refuse(actor, action, "last administrator");
            throw new IllegalArgumentException("The tenant must keep at least one active administrator");
        }
    }

    /** Increments the version and writes the audit row, in the caller's transaction. @return the new version */
    public long commit(Actor actor, String action, String targetType, String targetId, String details) {
        versions.changed(actor.tenantId());
        long version = versions.current(actor.tenantId());
        audit.save(new PermissionAuditLogEntity(UUID.randomUUID().toString(), actor.tenantId(), actor.userId(),
                action, targetType, targetId, details, version));
        return version;
    }

    /** Audit for a platform administrator's change to another tenant (the version was incremented by the caller). */
    public void auditPlatformChange(String tenantId, String action, String targetType, String targetId, String details) {
        String actorId = access.principal().map(p -> p.userId()).orElse(null);
        audit.save(new PermissionAuditLogEntity(UUID.randomUUID().toString(), tenantId, actorId, "PLATFORM_" + action,
                targetType, targetId, details, versions.current(tenantId)));
    }

    /** The ADMIN system role, created as a system role when the tenant has none yet. */
    public RoleEntity adminRole(String tenantId) {
        return roles.findByTenantIdAndCode(tenantId, ADMIN).map(r -> {
            if (!r.isSystem()) {
                r.setSystem(true);
                roles.save(r);
            }
            return r;
        }).orElseGet(() -> {
            RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), tenantId, ADMIN, "Tenant Administrator");
            role.setSystem(true);
            return roles.save(role);
        });
    }

    // ------------------------------------------------------------------ helpers

    private RoleEntity editableRole(Actor actor, String roleId, String action) {
        RoleEntity role = roles.findById(roleId).filter(r -> !r.isDeleted())
                .orElseThrow(() -> new NoSuchElementException("Role not found with ID: " + roleId));
        if (!role.getTenantId().equals(actor.tenantId())) {
            refuse(actor, action, "role of another tenant");
            throw new SecurityException("Unauthorized to modify role from another tenant");
        }
        if (isAdministratorRole(role) || CurrentUserAccess.isReservedRoleCode(role.getCode())) {
            refuse(actor, action, "administrator role");
            throw new SecurityException("The ADMIN role always holds every permission and cannot be changed");
        }
        return role;
    }

    /**
     * The tenant's ADMIN system role: the only role that holds every permission by definition. Other roles flagged
     * IsSystem (created with the tenant) are configured and deleted like any other role.
     */
    public static boolean isAdministratorRole(RoleEntity role) {
        return role.isSystem() && ADMIN.equals(role.getCode());
    }

    private void guardChange(Actor actor, String action, Set<String> changedCodes) {
        Set<String> missing = new TreeSet<>(changedCodes);
        missing.removeAll(actor.permissions());
        if (!missing.isEmpty()) {
            refuse(actor, action, "grants or revokes " + missing.size() + " permission(s) the actor does not hold");
            throw new SecurityException("You can only grant or revoke permissions you hold yourself: " + missing);
        }
    }

    private Set<String> requireGrantable(Collection<String> codes) {
        Set<String> grantable = grantableCodes();
        Set<String> requested = new TreeSet<>();
        for (String code : codes) {
            if (code == null || !grantable.contains(code)) {
                throw new IllegalArgumentException("Not a grantable permission: " + code);
            }
            requested.add(code);
        }
        return requested;
    }

    /** Active tenant-scope catalog codes: the only codes a tenant role can hold. */
    private Set<String> grantableCodes() {
        return new HashSet<>(contexts.allTenantPermissions());
    }

    private List<PermissionEntity> permissionsFor(Set<String> codes) {
        return permissions.findByIsDeletedFalse().stream()
                .filter(p -> codes.contains(p.getCode()) && p.isActive() && PermissionEntity.SCOPE_TENANT.equals(p.getScope()))
                .toList();
    }

    private Set<String> catalogCodesOf(RoleEntity role) {
        Set<String> grantable = grantableCodes();
        return role.getPermissions().stream().map(PermissionEntity::getCode).filter(grantable::contains)
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private Set<String> effectiveCodesOf(RoleEntity role) {
        return isAdministratorRole(role) ? grantableCodes() : catalogCodesOf(role);
    }

    /** Users holding the role, tenant-wide or in any unit (a role held in a unit cannot be deleted either). */
    private long members(String roleId) {
        return entityManager.createQuery("SELECT COUNT(u) FROM UserAccountEntity u WHERE u.isDeleted = false AND ("
                        + "EXISTS (SELECT 1 FROM UserAccountEntity m JOIN m.roles r WHERE m.id = u.id AND r.id = :role) "
                        + "OR EXISTS (SELECT 1 FROM UserUnitRoleEntity ucr WHERE ucr.userId = u.id AND ucr.roleId = :role))",
                        Long.class)
                .setParameter("role", roleId)
                .getSingleResult();
    }

    private RoleView view(RoleEntity role) {
        return new RoleView(role.getId(), role.getCode(), role.getName(), role.getDescription(), isAdministratorRole(role),
                sorted(effectiveCodesOf(role)), members(role.getId()));
    }

    private static List<String> sorted(Collection<String> codes) {
        return codes.stream().sorted().toList();
    }

    private static void refuse(Actor actor, String action, String reason) {
        log.warn("Refused {} by user {} in tenant {}: {}.", action, actor.userId(), actor.tenantId(), reason);
    }
}
