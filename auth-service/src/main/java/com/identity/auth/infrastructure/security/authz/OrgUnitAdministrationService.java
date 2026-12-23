package com.identity.auth.infrastructure.security.authz;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.infrastructure.persistence.entity.OrgUnitEntity;
import com.identity.auth.infrastructure.persistence.entity.OrgUnitTypeEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.entity.UserUnitRoleEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataOrgUnitRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataOrgUnitTypeRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserUnitRoleRepository;
import com.identity.auth.infrastructure.security.CurrentUserAccess;

/**
 * The tenant's organization tree and roles held in one unit (HR extension, Phase 1). Same rules as role
 * administration: every change locks the tenant's policy version (refusing a stale edit), passes the escalation guard
 * (D15, per unit), increments the version and writes an audit row in the same transaction.
 */
@Service
public class OrgUnitAdministrationService {

    private static final Logger log = LoggerFactory.getLogger(OrgUnitAdministrationService.class);
    private static final Pattern CODE = Pattern.compile("^[A-Z][A-Z0-9_]{0,29}$");

    public record OrgUnitView(String id, String code, String name, String status, String parentId, String typeId, String typeName) {
    }

    public record OrgUnitTypeView(String id, String code, String name, int displayOrder, boolean canOwnData) {
    }

    /** @param inactiveCodes codes of the role that do not count in a unit (not unit-scopable) */
    public record UnitRoleView(String roleCode, String roleName, String orgUnitId, String unitCode,
                               List<String> inactiveCodes) {
    }

    public record UnitRoleAssignment(String roleCode, String orgUnitId) {
    }

    private final RoleAdministrationService administration;
    private final AuthorizationContextService contexts;
    private final PolicyVersionService versions;
    private final SpringDataOrgUnitRepository units;
    private final SpringDataOrgUnitTypeRepository types;
    private final SpringDataRoleRepository roles;
    private final SpringDataUserUnitRoleRepository unitRoles;
    private final SpringDataUserCredentialRepository users;

    public OrgUnitAdministrationService(RoleAdministrationService administration, AuthorizationContextService contexts,
                                        PolicyVersionService versions, SpringDataOrgUnitRepository units,
                                        SpringDataOrgUnitTypeRepository types, SpringDataRoleRepository roles,
                                        SpringDataUserUnitRoleRepository unitRoles, SpringDataUserCredentialRepository users) {
        this.administration = administration;
        this.contexts = contexts;
        this.versions = versions;
        this.units = units;
        this.types = types;
        this.roles = roles;
        this.unitRoles = unitRoles;
        this.users = users;
    }

    // ------------------------------------------------------------------ unit types

    @Transactional(readOnly = true)
    public List<OrgUnitTypeView> types(String tenantId) {
        return types.findByTenantIdAndIsDeletedFalseOrderByDisplayOrderAscNameAsc(tenantId).stream()
                .map(t -> new OrgUnitTypeView(t.getId(), t.getCode(), t.getName(), t.getDisplayOrder(), t.isCanOwnData())).toList();
    }

    @Transactional
    public OrgUnitTypeView saveType(String typeId, String code, String name, int displayOrder, boolean canOwnData, Long expectedVersion) {
        var actor = administration.actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        String normalized = normalizeCode(code, OrgUnitMessages.TYPE_CODE_INVALID);
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException(OrgUnitMessages.TYPE_NAME_REQUIRED);
        if (trimmed.length() > 100) throw new IllegalArgumentException(OrgUnitMessages.TYPE_NAME_TOO_LONG);
        var sameCode = types.findByTenantIdAndCode(actor.tenantId(), normalized).filter(t -> !t.isDeleted());
        OrgUnitTypeEntity type;
        if (typeId == null || typeId.isBlank()) {
            if (sameCode.isPresent()) throw new IllegalArgumentException(String.format(OrgUnitMessages.TYPE_CODE_EXISTS, normalized));
            type = new OrgUnitTypeEntity(UUID.randomUUID().toString(), actor.tenantId(), normalized, trimmed);
        } else {
            type = typeOfTenant(actor.tenantId(), typeId);
            if (sameCode.isPresent() && !sameCode.get().getId().equals(type.getId()))
                throw new IllegalArgumentException(String.format(OrgUnitMessages.TYPE_CODE_EXISTS, normalized));
            type.setCode(normalized);
            type.setName(trimmed);
        }
        type.setDisplayOrder(displayOrder);
        type.setCanOwnData(canOwnData);
        types.save(type);
        administration.commit(actor, "UNIT_TYPE_SAVE", "UNIT_TYPE", type.getId(), "code=" + normalized);
        return new OrgUnitTypeView(type.getId(), type.getCode(), type.getName(), type.getDisplayOrder(), type.isCanOwnData());
    }

    @Transactional
    public void deleteType(String typeId, Long expectedVersion) {
        var actor = administration.actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        OrgUnitTypeEntity type = typeOfTenant(actor.tenantId(), typeId);
        boolean used = units.findByTenantIdAndIsDeletedFalseOrderByCode(actor.tenantId()).stream()
                .anyMatch(u -> type.getId().equals(u.getTypeId()));
        if (used) throw new IllegalArgumentException(OrgUnitMessages.TYPE_IN_USE);
        type.setDeleted(true);
        types.save(type);
        administration.commit(actor, "UNIT_TYPE_DELETE", "UNIT_TYPE", type.getId(), "code=" + type.getCode());
    }

    // ------------------------------------------------------------------ units

    /** The tenant's units, by code; inactive ones only with {@code includeInactive}. */
    @Transactional(readOnly = true)
    public List<OrgUnitView> units(String tenantId, boolean includeInactive) {
        Map<String, String> typeNames = new HashMap<>();
        types.findByTenantIdAndIsDeletedFalseOrderByDisplayOrderAscNameAsc(tenantId).forEach(t -> typeNames.put(t.getId(), t.getName()));
        return units.findByTenantIdAndIsDeletedFalseOrderByCode(tenantId).stream()
                .filter(u -> includeInactive || u.isActive())
                .map(u -> view(u, typeNames))
                .toList();
    }

    @Transactional
    public OrgUnitView createUnit(String code, String name, String parentId, String typeId, Long expectedVersion) {
        var actor = administration.actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        String normalized = normalizeCode(code, OrgUnitMessages.CODE_INVALID);
        String trimmed = requireName(name);
        if (units.findByTenantIdAndCode(actor.tenantId(), normalized).isPresent()) {
            throw new IllegalArgumentException(String.format(OrgUnitMessages.CODE_EXISTS, normalized));
        }
        OrgUnitEntity unit = new OrgUnitEntity(UUID.randomUUID().toString(), actor.tenantId(), normalized, trimmed);
        unit.setParentId(parentOrNull(actor.tenantId(), parentId));
        unit.setTypeId(typeIdOrNull(actor.tenantId(), typeId));
        unit.setCreatedBy(actor.userId());
        units.save(unit);
        administration.commit(actor, "UNIT_CREATE", "UNIT", unit.getId(), "code=" + normalized);
        return view(unit, typeNamesOf(actor.tenantId()));
    }

    /**
     * Renames a unit, moves it in the tree or changes its status. Deactivating it ends every role held in it (fail
     * closed); moving it changes which roles reach it, so the policy version goes up either way.
     */
    @Transactional
    public OrgUnitView updateUnit(String unitId, String code, String name, String status, String parentId, String typeId,
                                  Long expectedVersion) {
        var actor = administration.actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        OrgUnitEntity unit = unitOfTenant(actor.tenantId(), unitId);
        String normalized = normalizeCode(code, OrgUnitMessages.CODE_INVALID);
        String trimmed = requireName(name);
        String newStatus = status == null ? unit.getStatus() : status.trim().toUpperCase();
        if (!OrgUnitEntity.ACTIVE.equals(newStatus) && !OrgUnitEntity.INACTIVE.equals(newStatus)) {
            throw new IllegalArgumentException(OrgUnitMessages.STATUS_INVALID);
        }
        if (!normalized.equals(unit.getCode())
                && units.findByTenantIdAndCode(actor.tenantId(), normalized).isPresent()) {
            throw new IllegalArgumentException(String.format(OrgUnitMessages.CODE_EXISTS, normalized));
        }
        String newParent = parentOrNull(actor.tenantId(), parentId);
        if (contexts.treeOf(actor.tenantId()).wouldCreateCycle(unit.getId(), newParent)) {
            throw new IllegalArgumentException(OrgUnitMessages.PARENT_CYCLE);
        }
        String details = "code=" + unit.getCode() + "->" + normalized + " status=" + unit.getStatus() + "->" + newStatus
                + " parent=" + unit.getParentId() + "->" + newParent;
        unit.setCode(normalized);
        unit.setName(trimmed);
        unit.setStatus(newStatus);
        unit.setParentId(newParent);
        unit.setTypeId(typeIdOrNull(actor.tenantId(), typeId));
        unit.setUpdatedAt(LocalDateTime.now());
        unit.setUpdatedBy(actor.userId());
        units.save(unit);
        administration.commit(actor, "UNIT_UPDATE", "UNIT", unit.getId(), details);
        return view(unit, typeNamesOf(actor.tenantId()));
    }

    // ------------------------------------------------------------------ roles held in a unit

    @Transactional(readOnly = true)
    public List<UnitRoleView> unitRolesOf(String userId) {
        var actor = administration.actor();
        UserAccountEntity user = userOfTenant(actor.tenantId(), userId);
        Set<String> scopable = contexts.unitScopablePermissions();
        Map<String, OrgUnitEntity> unitById = new HashMap<>();
        units.findByTenantIdAndIsDeletedFalseOrderByCode(actor.tenantId()).forEach(c -> unitById.put(c.getId(), c));
        List<UnitRoleView> views = new ArrayList<>();
        for (UserUnitRoleEntity row : unitRoles.findByUserId(user.getId())) {
            RoleEntity role = roles.findById(row.getRoleId()).filter(r -> !r.isDeleted()).orElse(null);
            OrgUnitEntity unit = unitById.get(row.getOrgUnitId());
            if (role == null || unit == null) continue;
            views.add(new UnitRoleView(role.getCode(), role.getName(), unit.getId(), unit.getCode(), inactiveCodes(role, scopable)));
        }
        views.sort(Comparator.comparing(UnitRoleView::unitCode).thenComparing(UnitRoleView::roleCode));
        return views;
    }

    /**
     * Replaces the roles the user holds in units. Assigning or removing a role in a unit needs, for every code of that
     * role that counts in a unit, the code tenant-wide, or in that unit or a unit above it (D15 per unit).
     */
    @Transactional
    public List<UnitRoleView> setUnitRoles(String userId, Collection<UnitRoleAssignment> requested, Long expectedVersion) {
        var actor = administration.actor();
        versions.lockAndCheck(actor.tenantId(), expectedVersion);
        UserAccountEntity user = userOfTenant(actor.tenantId(), userId);
        administration.ensureCanManageUser(actor, user, "USER_UNIT_ROLES_SET");

        Set<String> scopable = contexts.unitScopablePermissions();
        Map<String, RoleEntity> roleById = new HashMap<>();
        Set<UserUnitRoleEntity.Key> after = new LinkedHashSet<>();
        Set<String> afterLabels = new TreeSet<>();
        for (UnitRoleAssignment a : requested == null ? List.<UnitRoleAssignment>of() : requested) {
            if (a == null || a.roleCode() == null || a.orgUnitId() == null) {
                throw new IllegalArgumentException(OrgUnitMessages.ASSIGNMENT_INCOMPLETE);
            }
            RoleEntity role = roles.findByTenantIdAndCode(actor.tenantId(), a.roleCode().trim().toUpperCase())
                    .filter(r -> !r.isDeleted())
                    .orElseThrow(() -> new IllegalArgumentException(String.format(OrgUnitMessages.ROLE_NOT_FOUND, a.roleCode())));
            if (RoleAdministrationService.isAdministratorRole(role) || CurrentUserAccess.isReservedRoleCode(role.getCode())) {
                throw new IllegalArgumentException(String.format(OrgUnitMessages.ROLE_TENANT_WIDE_ONLY, role.getCode()));
            }
            OrgUnitEntity unit = unitOfTenant(actor.tenantId(), a.orgUnitId());
            if (!unit.isActive()) {
                throw new IllegalArgumentException(String.format(OrgUnitMessages.UNIT_INACTIVE, unit.getCode()));
            }
            roleById.put(role.getId(), role);
            after.add(new UserUnitRoleEntity.Key(user.getId(), role.getId(), unit.getId()));
            afterLabels.add(role.getCode() + "@" + unit.getCode());
        }

        List<UserUnitRoleEntity> current = unitRoles.findByUserId(user.getId());
        Set<UserUnitRoleEntity.Key> before = new HashSet<>();
        current.forEach(r -> before.add(new UserUnitRoleEntity.Key(r.getUserId(), r.getRoleId(), r.getOrgUnitId())));

        var mine = contexts.contextFor(actor.userId(), actor.tenantId()).unitPermissions();
        List<UserUnitRoleEntity> removed = current.stream()
                .filter(r -> !after.contains(new UserUnitRoleEntity.Key(r.getUserId(), r.getRoleId(), r.getOrgUnitId())))
                .toList();
        for (UserUnitRoleEntity r : removed) {
            RoleEntity role = roles.findById(r.getRoleId()).orElse(null);
            if (role != null) guardUnitChange(actor, mine, role, r.getOrgUnitId(), scopable);
        }
        List<UserUnitRoleEntity> added = new ArrayList<>();
        for (UserUnitRoleEntity.Key key : after) {
            if (before.contains(key)) continue;
            guardUnitChange(actor, mine, roleById.get(key.roleId()), key.orgUnitId(), scopable);
            added.add(new UserUnitRoleEntity(key.userId(), key.roleId(), key.orgUnitId(), actor.userId()));
        }
        if (removed.isEmpty() && added.isEmpty()) {
            return unitRolesOf(user.getId());
        }
        unitRoles.deleteAll(removed);
        unitRoles.saveAll(added);
        unitRoles.flush();
        long version = administration.commit(actor, "USER_UNIT_ROLES_SET", "USER", user.getId(), "unitRoles=" + afterLabels);
        log.info("Unit roles of user {} in tenant {} set by {} (policy version {}).", user.getId(), actor.tenantId(), actor.userId(), version);
        return unitRolesOf(user.getId());
    }

    // ------------------------------------------------------------------ helpers

    /** The actor must hold every unit-scopable code of the role tenant-wide, or in the unit (themselves or above it). */
    private void guardUnitChange(RoleAdministrationService.Actor actor, Map<String, List<String>> actorUnits,
                                 RoleEntity role, String orgUnitId, Set<String> scopable) {
        Set<String> missing = new TreeSet<>(administration.codesOf(role));
        missing.retainAll(scopable);
        missing.removeAll(actor.permissions());
        // unitPermissions of the actor already include what reaches the unit from above (the tree is expanded there).
        missing.removeAll(actorUnits.getOrDefault(orgUnitId, List.of()));
        if (!missing.isEmpty()) {
            log.warn("Refused USER_UNIT_ROLES_SET by user {} in tenant {}: role {} holds permissions the actor does not hold in the unit.",
                    actor.userId(), actor.tenantId(), role.getCode());
            throw new SecurityException(String.format(OrgUnitMessages.ROLE_BEYOND_ACTOR, missing));
        }
    }

    private List<String> inactiveCodes(RoleEntity role, Set<String> scopable) {
        return administration.codesOf(role).stream().filter(c -> !scopable.contains(c)).sorted().toList();
    }

    private OrgUnitEntity unitOfTenant(String tenantId, String unitId) {
        return units.findById(unitId == null ? "" : unitId)
                .filter(c -> !c.isDeleted() && c.getTenantId().equals(tenantId))
                .orElseThrow(() -> new NoSuchElementException(OrgUnitMessages.UNIT_NOT_FOUND));
    }

    private OrgUnitTypeEntity typeOfTenant(String tenantId, String typeId) {
        return types.findById(typeId == null ? "" : typeId)
                .filter(t -> !t.isDeleted() && t.getTenantId().equals(tenantId))
                .orElseThrow(() -> new NoSuchElementException(OrgUnitMessages.TYPE_NOT_FOUND));
    }

    private UserAccountEntity userOfTenant(String tenantId, String userId) {
        return users.findById(userId == null ? "" : userId)
                .filter(u -> !u.isDeleted() && tenantId.equals(u.getTenantId()))
                .orElseThrow(() -> new NoSuchElementException(OrgUnitMessages.USER_NOT_FOUND));
    }

    /** A parent of the tenant, or null for a top-level unit. */
    private String parentOrNull(String tenantId, String parentId) {
        if (parentId == null || parentId.isBlank()) return null;
        return units.findById(parentId).filter(p -> !p.isDeleted() && p.getTenantId().equals(tenantId))
                .orElseThrow(() -> new NoSuchElementException(OrgUnitMessages.PARENT_NOT_FOUND)).getId();
    }

    private String typeIdOrNull(String tenantId, String typeId) {
        return typeId == null || typeId.isBlank() ? null : typeOfTenant(tenantId, typeId).getId();
    }

    private Map<String, String> typeNamesOf(String tenantId) {
        Map<String, String> names = new HashMap<>();
        types.findByTenantIdAndIsDeletedFalseOrderByDisplayOrderAscNameAsc(tenantId).forEach(t -> names.put(t.getId(), t.getName()));
        return names;
    }

    private static String normalizeCode(String code, String invalidMessage) {
        String normalized = code == null ? "" : code.trim().toUpperCase();
        if (!CODE.matcher(normalized).matches()) {
            throw new IllegalArgumentException(invalidMessage);
        }
        return normalized;
    }

    private static String requireName(String name) {
        if (name == null || name.isBlank()) throw new IllegalArgumentException(OrgUnitMessages.NAME_REQUIRED);
        String trimmed = name.trim();
        if (trimmed.length() > 150) throw new IllegalArgumentException(OrgUnitMessages.NAME_TOO_LONG);
        return trimmed;
    }

    private static OrgUnitView view(OrgUnitEntity u, Map<String, String> typeNames) {
        return new OrgUnitView(u.getId(), u.getCode(), u.getName(), u.getStatus(), u.getParentId(), u.getTypeId(),
                u.getTypeId() == null ? "" : typeNames.getOrDefault(u.getTypeId(), ""));
    }
}
