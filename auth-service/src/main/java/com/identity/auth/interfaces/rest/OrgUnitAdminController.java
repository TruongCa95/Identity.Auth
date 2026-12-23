package com.identity.auth.interfaces.rest;

import java.util.List;
import java.util.Map;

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
import com.identity.auth.infrastructure.security.CurrentUserAccess;
import com.identity.auth.infrastructure.security.authz.OrgUnitAdministrationService;
import com.identity.auth.infrastructure.security.authz.OrgUnitAdministrationService.OrgUnitTypeView;
import com.identity.auth.infrastructure.security.authz.OrgUnitAdministrationService.OrgUnitView;
import com.identity.auth.infrastructure.security.authz.OrgUnitAdministrationService.UnitRoleAssignment;
import com.identity.auth.infrastructure.security.authz.OrgUnitAdministrationService.UnitRoleView;

/**
 * The signed-in user's tenant: its organization tree, the kinds of unit, and the roles a user holds in units
 * (HR extension, Phase 1).
 * <ul>
 *   <li>{@code GET  /api/admin/org-units}: every unit, inactive ones included ({@code ORG_ADMIN.UNIT_VIEW}).</li>
 *   <li>{@code GET  /api/admin/org-units/active}: active units, for pickers (any member of the tenant).</li>
 *   <li>{@code POST /api/admin/org-units}, {@code PUT /api/admin/org-units/{id}} ({@code ORG_ADMIN.UNIT_MANAGE}).</li>
 *   <li>{@code GET/POST/PUT/DELETE /api/admin/org-unit-types}: the tenant's kinds of unit.</li>
 *   <li>{@code GET/PUT /api/admin/users/{id}/unit-roles}: the roles a user holds in units
 *       ({@code USER_ADMIN.VIEW} / {@code USER_ADMIN.UPDATE}, with the per-unit escalation guard).</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin")
public class OrgUnitAdminController {

    /** @param assignments the complete new list; @param expectedVersion the policy version the screen edited */
    public record UnitRolesRequest(List<UnitRoleAssignment> assignments, Long expectedVersion) {
    }

    private final OrgUnitAdministrationService orgUnits;
    private final CurrentUserAccess access;

    public OrgUnitAdminController(OrgUnitAdministrationService orgUnits, CurrentUserAccess access) {
        this.orgUnits = orgUnits;
        this.access = access;
    }

    // ------------------------------------------------------------------ units

    @GetMapping("/org-units")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_VIEW')")
    public ResponseEntity<ApiResponse<List<OrgUnitView>>> list() {
        return ResponseEntity.ok(ApiResponse.success("Units retrieved", orgUnits.units(access.requireTenantId(), true)));
    }

    @GetMapping("/org-units/active")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<List<OrgUnitView>>> active() {
        return ResponseEntity.ok(ApiResponse.success("Units retrieved", orgUnits.units(access.requireTenantId(), false)));
    }

    @PostMapping("/org-units")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_MANAGE')")
    public ResponseEntity<ApiResponse<OrgUnitView>> create(@RequestBody Map<String, Object> request) {
        return ResponseEntity.ok(ApiResponse.success("Unit created", orgUnits.createUnit(text(request, "code"),
                text(request, "name"), text(request, "parentId"), text(request, "typeId"), expectedVersion(request))));
    }

    @PutMapping("/org-units/{id}")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_MANAGE')")
    public ResponseEntity<ApiResponse<OrgUnitView>> update(@PathVariable String id, @RequestBody Map<String, Object> request) {
        return ResponseEntity.ok(ApiResponse.success("Unit updated", orgUnits.updateUnit(id, text(request, "code"),
                text(request, "name"), text(request, "status"), text(request, "parentId"), text(request, "typeId"),
                expectedVersion(request))));
    }

    // ------------------------------------------------------------------ unit types

    @GetMapping("/org-unit-types")
    @PreAuthorize("@access.isTenantMember()")
    public ResponseEntity<ApiResponse<List<OrgUnitTypeView>>> types() {
        return ResponseEntity.ok(ApiResponse.success("Unit types retrieved", orgUnits.types(access.requireTenantId())));
    }

    @PostMapping("/org-unit-types")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_MANAGE')")
    public ResponseEntity<ApiResponse<OrgUnitTypeView>> createType(@RequestBody Map<String, Object> request) {
        return ResponseEntity.ok(ApiResponse.success("Unit type created", orgUnits.saveType(null, text(request, "code"),
                text(request, "name"), number(request, "displayOrder"), flag(request, "canOwnData"), expectedVersion(request))));
    }

    @PutMapping("/org-unit-types/{id}")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_MANAGE')")
    public ResponseEntity<ApiResponse<OrgUnitTypeView>> updateType(@PathVariable String id, @RequestBody Map<String, Object> request) {
        return ResponseEntity.ok(ApiResponse.success("Unit type updated", orgUnits.saveType(id, text(request, "code"),
                text(request, "name"), number(request, "displayOrder"), flag(request, "canOwnData"), expectedVersion(request))));
    }

    @DeleteMapping("/org-unit-types/{id}")
    @PreAuthorize("@access.can('ORG_ADMIN.UNIT_MANAGE')")
    public ResponseEntity<ApiResponse<Void>> deleteType(@PathVariable String id, @RequestParam(required = false) Long expectedVersion) {
        orgUnits.deleteType(id, expectedVersion);
        return ResponseEntity.ok(ApiResponse.success("Unit type deleted"));
    }

    // ------------------------------------------------------------------ roles held in a unit

    @GetMapping("/users/{id}/unit-roles")
    @PreAuthorize("@access.can('USER_ADMIN.VIEW')")
    public ResponseEntity<ApiResponse<List<UnitRoleView>>> unitRoles(@PathVariable String id) {
        return ResponseEntity.ok(ApiResponse.success("Unit roles retrieved", orgUnits.unitRolesOf(id)));
    }

    @PutMapping("/users/{id}/unit-roles")
    @PreAuthorize("@access.can('USER_ADMIN.UPDATE')")
    public ResponseEntity<ApiResponse<List<UnitRoleView>>> setUnitRoles(@PathVariable String id,
                                                                      @RequestBody(required = false) UnitRolesRequest request) {
        List<UnitRoleAssignment> assignments = request == null || request.assignments() == null ? List.of() : request.assignments();
        return ResponseEntity.ok(ApiResponse.success("Unit roles updated",
                orgUnits.setUnitRoles(id, assignments, request == null ? null : request.expectedVersion())));
    }

    private static String text(Map<String, Object> request, String key) {
        Object value = request.get(key);
        return value instanceof String s ? s : null;
    }

    private static boolean flag(Map<String, Object> request, String key) {
        return Boolean.TRUE.equals(request.get(key));
    }

    private static int number(Map<String, Object> request, String key) {
        return request.get(key) instanceof Number n ? n.intValue() : 0;
    }

    private static Long expectedVersion(Map<String, Object> request) {
        Object value = request.get("expectedVersion");
        return value instanceof Number n ? n.longValue() : null;
    }
}
