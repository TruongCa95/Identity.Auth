package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.identity.auth.infrastructure.persistence.entity.OrgUnitEntity;
import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.entity.UserUnitRoleEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataOrgUnitRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionAuditLogRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserUnitRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.CatalogSynchronizer;
import com.identity.auth.infrastructure.security.authz.DirectoryService;
import com.identity.auth.infrastructure.security.authz.PlatformTenantSynchronizer;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.Jwts;
import jakarta.servlet.Filter;

/**
 * HR extension, Phase 1: orgUnits of a tenant and roles held in one unit. A role held in a unit grants there only
 * its unit-scopable codes; tenant-wide assignments are unchanged; assignment follows the escalation guard per unit.
 */
@SpringBootTest
@ActiveProfiles("test")
class OrgUnitScopeTest {

    static final String ISSUER = "https://auth.company.com";
    static final String TENANT_A = "cs-tenant-a";
    static final String TENANT_B = "cs-tenant-b";
    /** Flagged unit-scopable in the test (the catalog decides it in production). */
    static final List<String> SCOPABLE = List.of("CLASSROOM.ACCESS", "CLASSROOM.VIEW", "CLASSROOM.UPDATE");

    @Autowired WebApplicationContext context;
    @Autowired RsaKeyProvider keys;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataPermissionRepository permissions;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired SpringDataPasswordResetTokenRepository resetTokens;
    @Autowired SpringDataPermissionAuditLogRepository audit;
    @Autowired SpringDataOrgUnitRepository orgUnits;
    @Autowired SpringDataUserUnitRoleRepository unitRoles;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired PolicyVersionService versions;
    @Autowired CatalogSynchronizer synchronizer;
    @Autowired PlatformTenantSynchronizer platformSync;
    @Autowired AuthorizationContextService contexts;
    @Autowired DirectoryService directory;
    @Autowired JdbcTemplate jdbc;

    MockMvc mvc;
    String vlb;
    String tc;
    String off;
    String foreignUnit;
    RoleEntity adminRole;
    RoleEntity unitManagerRole;
    RoleEntity userAdminRole;
    String admin;
    String manager;
    String teacher;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();
        unitRoles.deleteAll();
        orgUnits.deleteAll();
        resetTokens.deleteAll();
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
        tenants.deleteAll();
        audit.deleteAll();
        jdbc.update("DELETE FROM AuthorizationPolicyVersions");
        synchronizer.sync();
        for (PermissionEntity p : permissions.findAll()) {
            p.setUnitScopable(false);
            permissions.save(p);
        }
        for (String code : SCOPABLE) {
            PermissionEntity p = permission(code);
            p.setUnitScopable(true);
            permissions.save(p);
        }

        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "cs-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "cs-b", "ACTIVE"));
        platformSync.sync();
        vlb = unit(TENANT_A, "VLB", true);
        tc = unit(TENANT_A, "TC", true);
        off = unit(TENANT_A, "OFF", false);
        foreignUnit = unit(TENANT_B, "VLB", true);

        adminRole = role(TENANT_A, "ADMIN", true);
        // PAYROLL.PAYMENT_VIEW is not unit-scopable: it must not count in a unit.
        unitManagerRole = role(TENANT_A, "UNIT_MANAGER", false,
                "CLASSROOM.ACCESS", "CLASSROOM.VIEW", "CLASSROOM.UPDATE", "PAYROLL.ACCESS", "PAYROLL.PAYMENT_VIEW");
        userAdminRole = role(TENANT_A, "USER_ADMIN", false, "USER_ADMIN.ACCESS", "USER_ADMIN.VIEW", "USER_ADMIN.UPDATE");
        RoleEntity teacherRole = role(TENANT_A, "TEACHER", false, "TIMESHEET.ACCESS", "TIMESHEET.VIEW");
        admin = user(TENANT_A, "admin", adminRole);
        manager = user(TENANT_A, "manager", userAdminRole);
        teacher = user(TENANT_A, "teacher", teacherRole);
    }

    // ------------------------------------------------------------------ the context

    @Test
    void withoutUnitRolesTheContextIsUnchanged() {
        var ctx = contexts.contextFor(teacher, TENANT_A);
        assertThat(ctx.permissions()).containsExactly("TIMESHEET.ACCESS", "TIMESHEET.VIEW");
        assertThat(ctx.unitPermissions()).isEmpty();
    }

    @Test
    void aRoleHeldInAUnitGrantsOnlyItsUnitScopableCodesThere() {
        hold(teacher, unitManagerRole, vlb);

        var ctx = contexts.contextFor(teacher, TENANT_A);
        assertThat(ctx.permissions()).containsExactly("TIMESHEET.ACCESS", "TIMESHEET.VIEW");
        assertThat(ctx.unitPermissions()).containsOnlyKeys(vlb);
        assertThat(ctx.unitPermissions().get(vlb)).containsExactly("CLASSROOM.ACCESS", "CLASSROOM.UPDATE", "CLASSROOM.VIEW");
    }

    @Test
    void codesHeldTenantWideAreNotRepeatedForAUnit() {
        RoleEntity viewer = role(TENANT_A, "VIEWER", false, "CLASSROOM.ACCESS", "CLASSROOM.VIEW");
        UserAccountEntity u = users.findById(teacher).orElseThrow();
        u.getRoles().add(viewer);
        users.save(u);
        hold(teacher, unitManagerRole, vlb);

        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions().get(vlb)).containsExactly("CLASSROOM.UPDATE");
    }

    @Test
    void anInactiveUnitOrTheAdminRoleInAUnitGrantsNothing() {
        hold(teacher, unitManagerRole, off);
        hold(teacher, adminRole, tc);

        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).isEmpty();
    }

    @Test
    void holdersOfCountsAUnitOnlyWhenAsked() {
        hold(teacher, unitManagerRole, vlb);

        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false)).doesNotContain(teacher);
        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false, vlb)).containsExactly(teacher);
        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false, tc)).isEmpty();
        assertThat(contexts.holdersOf(TENANT_A, "PAYROLL.PAYMENT_VIEW", false, vlb)).isEmpty();
        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", true, tc)).containsExactly(admin);
        assertThat(directory.usersWithPermission(TENANT_A, "CLASSROOM.VIEW", false, vlb))
                .extracting(DirectoryService.DirectoryEntry::id).containsExactly(teacher);
    }

    @Test
    void theDirectoryListsTheTenantsOrgUnitsOnly() {
        assertThat(directory.orgUnits(TENANT_A)).extracting(DirectoryService.DirectoryOrgUnit::code)
                .containsExactly("OFF", "TC", "VLB");
        assertThat(directory.orgUnits(TENANT_A)).filteredOn(c -> c.code().equals("OFF"))
                .extracting(DirectoryService.DirectoryOrgUnit::active).containsExactly(false);
        assertThat(directory.orgUnits(TENANT_B)).extracting(DirectoryService.DirectoryOrgUnit::id).containsExactly(foreignUnit);
    }

    // ------------------------------------------------------------------ assigning roles in orgUnits

    @Test
    void anAdministratorAssignsARoleInAUnitWithVersionAndAudit() throws Exception {
        long before = versions.current(TENANT_A);

        MvcResult result = expect(putJson("/api/admin/users/" + teacher + "/unit-roles",
                assignments(before, "UNIT_MANAGER", vlb), admin), 200);

        assertThat(body(result)).contains("\"unitCode\":\"VLB\"").contains("PAYROLL.PAYMENT_VIEW");
        assertThat(versions.current(TENANT_A)).isGreaterThan(before);
        assertThat(audit.findAll()).anyMatch(a -> a.getAction().equals("USER_UNIT_ROLES_SET"));
        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).containsOnlyKeys(vlb);

        expect(putJson("/api/admin/users/" + teacher + "/unit-roles", assignments(versions.current(TENANT_A)), admin), 200);
        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).isEmpty();
    }

    @Test
    void theAdminRoleAnInactiveUnitOrAnotherTenantsUnitAreRefused() throws Exception {
        String path = "/api/admin/users/" + teacher + "/unit-roles";
        expect(putJson(path, assignments(null, "ADMIN", vlb), admin), 400);
        expect(putJson(path, assignments(null, "UNIT_MANAGER", off), admin), 400);
        expect(putJson(path, assignments(null, "UNIT_MANAGER", foreignUnit), admin), 404);
        assertThat(unitRoles.findByUserId(teacher)).isEmpty();
    }

    @Test
    void aStaleEditIsRefused() throws Exception {
        long stale = versions.current(TENANT_A);
        expect(postJson("/api/admin/org-units", "{\"code\":\"SM\",\"name\":\"Smart City\"}", admin), 200); // a newer version
        expect(putJson("/api/admin/users/" + teacher + "/unit-roles", assignments(stale, "UNIT_MANAGER", vlb), admin), 409);
    }

    @Test
    void aRoleIsAssignedInAUnitOnlyByWhoHoldsItsCodesThere() throws Exception {
        // The manager administers users tenant-wide and holds the unit manager role in VLB only. The newcomer holds
        // nothing yet (a target holding more than the manager could not be managed at all).
        hold(manager, unitManagerRole, vlb);
        String newcomer = user(TENANT_A, "newcomer", role(TENANT_A, "NOTHING", false));
        String path = "/api/admin/users/" + newcomer + "/unit-roles";

        expect(putJson(path, assignments(null, "UNIT_MANAGER", vlb), manager), 200);
        expect(putJson(path, assignments(null, "UNIT_MANAGER", tc), manager), 403);
        assertThat(unitRoles.findByUserId(newcomer)).extracting(UserUnitRoleEntity::getOrgUnitId).containsExactly(vlb);
    }

    @Test
    void aRoleHeldInAUnitCannotBeDeleted() throws Exception {
        hold(teacher, unitManagerRole, vlb);
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + unitManagerRole.getId()
                        + "?expectedVersion=" + versions.current(TENANT_A))
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 400);
    }

    // ------------------------------------------------------------------ orgUnits

    @Test
    void orgUnitsAreManagedByHoldersOfUnitManageAndListedForMembers() throws Exception {
        expect(postJson("/api/admin/org-units", "{\"code\":\"sm\",\"name\":\"Smart City\"}", admin), 200);
        expect(postJson("/api/admin/org-units", "{\"code\":\"SM\",\"name\":\"Duplicate\"}", admin), 400);
        expect(postJson("/api/admin/org-units", "{\"code\":\"XX\",\"name\":\"Nope\"}", teacher), 403);

        assertThat(body(expect(get("/api/admin/org-units/active", teacher), 200))).contains("\"SM\"").doesNotContain("\"OFF\"");
        assertThat(body(expect(get("/api/admin/org-units", admin), 200))).contains("\"OFF\"");
        expect(get("/api/admin/org-units", teacher), 403);
    }

    @Test
    void deactivatingAUnitEndsTheRolesHeldInIt() throws Exception {
        hold(teacher, unitManagerRole, vlb);
        long before = versions.current(TENANT_A);

        expect(putJson("/api/admin/org-units/" + vlb, "{\"code\":\"VLB\",\"name\":\"Vincom\",\"status\":\"INACTIVE\"}", admin), 200);

        assertThat(versions.current(TENANT_A)).isGreaterThan(before);
        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).isEmpty();
    }

    // ------------------------------------------------------------------ the tree

    @Test
    void aRoleHeldInAUnitReachesItsDescendantsButNotItsSiblingsOrAncestors() {
        String child = unit(TENANT_A, "VLB-TEACH", true, vlb);
        String grandChild = unit(TENANT_A, "VLB-TEACH-A", true, child);
        hold(teacher, unitManagerRole, child);

        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).containsOnlyKeys(child, grandChild);

        hold(manager, unitManagerRole, vlb);
        assertThat(contexts.contextFor(manager, TENANT_A).unitPermissions()).containsOnlyKeys(vlb, child, grandChild);
    }

    @Test
    void anInactiveDescendantIsNotReached() {
        String child = unit(TENANT_A, "VLB-OLD", false, vlb);
        hold(teacher, unitManagerRole, vlb);

        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).containsOnlyKeys(vlb)
                .doesNotContainKey(child);
    }

    @Test
    void holdersOfSeesARoleHeldInAnAncestor() {
        String child = unit(TENANT_A, "VLB-TEACH", true, vlb);
        hold(teacher, unitManagerRole, vlb);

        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false, child)).containsExactly(teacher);
        assertThat(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false, tc)).isEmpty();
    }

    @Test
    void usersWithRolesInAUnitCountTenantWideUnitAndAncestorHoldersOnly() {
        String child = unit(TENANT_A, "VLB-TEACH", true, vlb);
        String grandChild = unit(TENANT_A, "VLB-TEACH-1", true, child);
        String sibling = unit(TENANT_A, "VLB-OTHER", true, vlb);
        hold(teacher, unitManagerRole, vlb);                       // held in an ancestor of the grandchild
        hold(manager, unitManagerRole, sibling);                   // held in a sibling branch
        hold(admin, adminRole, vlb);                               // ADMIN never counts in a unit
        String tenantWide = user(TENANT_A, "wide", unitManagerRole);

        List<String> codes = List.of("UNIT_MANAGER");
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, grandChild))).containsExactlyInAnyOrder(teacher, tenantWide);
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, vlb))).containsExactlyInAnyOrder(teacher, tenantWide);
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, sibling))).containsExactlyInAnyOrder(teacher, manager, tenantWide);
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, tc))).containsExactly(tenantWide);
        assertThat(ids(directory.usersWithRoles(TENANT_A, List.of("ADMIN"), grandChild))).containsExactly(admin);
        // Without a unit nothing held in a unit counts.
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes))).containsExactly(tenantWide);
    }

    @Test
    void usersWithRolesInAUnitSkipDisabledLockedAndInactiveUnits() {
        hold(teacher, unitManagerRole, vlb);
        hold(manager, unitManagerRole, vlb);
        hold(admin, unitManagerRole, off);
        UserAccountEntity locked = users.findById(manager).orElseThrow();
        locked.setLocked(true);
        users.save(locked);

        List<String> codes = List.of("UNIT_MANAGER");
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, vlb))).containsExactly(teacher);
        // An inactive unit reaches nobody (its own roles do not count); only tenant-wide holders remain.
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, off))).isEmpty();
        assertThat(directory.orgUnitExists(TENANT_A, off)).isTrue();
        assertThat(directory.orgUnitExists(TENANT_A, foreignUnit)).isFalse();
        // Same answer as holdersOf for a permission those roles carry in the unit.
        assertThat(ids(directory.usersWithRoles(TENANT_A, codes, vlb)))
                .isEqualTo(contexts.holdersOf(TENANT_A, "CLASSROOM.VIEW", false, vlb));
    }

    private static List<String> ids(List<DirectoryService.DirectoryEntry> entries) {
        return entries.stream().map(DirectoryService.DirectoryEntry::id).toList();
    }

    @Test
    void movingAUnitUnderItsOwnDescendantIsRefused() throws Exception {
        String child = unit(TENANT_A, "VLB-TEACH", true, vlb);

        expect(putJson("/api/admin/org-units/" + vlb,
                "{\"code\":\"VLB\",\"name\":\"Vincom\",\"parentId\":\"" + child + "\"}", admin), 400);
        expect(putJson("/api/admin/org-units/" + vlb,
                "{\"code\":\"VLB\",\"name\":\"Vincom\",\"parentId\":\"" + vlb + "\"}", admin), 400);
    }

    @Test
    void movingAUnitChangesWhoReachesIt() throws Exception {
        hold(teacher, unitManagerRole, tc);
        long before = versions.current(TENANT_A);
        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).containsOnlyKeys(tc);

        expect(putJson("/api/admin/org-units/" + vlb,
                "{\"code\":\"VLB\",\"name\":\"Vincom\",\"parentId\":\"" + tc + "\"}", admin), 200);

        assertThat(versions.current(TENANT_A)).isGreaterThan(before);
        assertThat(contexts.contextFor(teacher, TENANT_A).unitPermissions()).containsOnlyKeys(tc, vlb);
    }

    @Test
    void aParentOfAnotherTenantIsRefused() throws Exception {
        expect(postJson("/api/admin/org-units",
                "{\"code\":\"X1\",\"name\":\"Child\",\"parentId\":\"" + foreignUnit + "\"}", admin), 404);
    }

    @Test
    void unitTypesAreManagedPerTenantAndShownOnUnits() throws Exception {
        MvcResult type = expect(postJson("/api/admin/org-unit-types",
                "{\"code\":\"CENTER\",\"name\":\"Trung tâm\",\"displayOrder\":1,\"canOwnData\":true}", admin), 200);
        String typeId = com.jayway.jsonpath.JsonPath.read(body(type), "$.data.id");

        expect(postJson("/api/admin/org-units",
                "{\"code\":\"SM\",\"name\":\"Smart City\",\"typeId\":\"" + typeId + "\"}", admin), 200);
        assertThat(body(expect(get("/api/admin/org-units", admin), 200))).contains("Trung tâm");
        assertThat(directory.orgUnits(TENANT_A)).filteredOn(u -> u.code().equals("SM"))
                .extracting(DirectoryService.DirectoryOrgUnit::canOwnData).containsExactly(true);
        assertThat(directory.orgUnits(TENANT_A)).filteredOn(u -> u.code().equals("TC"))
                .extracting(DirectoryService.DirectoryOrgUnit::canOwnData).containsExactly(false);
        expect(postJson("/api/admin/org-unit-types", "{\"code\":\"X\",\"name\":\"X\"}", teacher), 403);
        expect(postJson("/api/admin/org-unit-types", "{\"code\":\"CENTER\",\"name\":\"Again\"}", admin), 400);
    }

    // ------------------------------------------------------------------ helpers

    private void hold(String userId, RoleEntity role, String orgUnitId) {
        unitRoles.save(new UserUnitRoleEntity(userId, role.getId(), orgUnitId, "test"));
    }

    private String unit(String tenantId, String code, boolean active, String parentId) {
        OrgUnitEntity c = new OrgUnitEntity(UUID.randomUUID().toString(), tenantId, code, code + " unit");
        c.setParentId(parentId);
        if (!active) c.setStatus(OrgUnitEntity.INACTIVE);
        return orgUnits.save(c).getId();
    }

    private String unit(String tenantId, String code, boolean active) {
        OrgUnitEntity c = new OrgUnitEntity(UUID.randomUUID().toString(), tenantId, code, code + " unit");
        if (!active) c.setStatus(OrgUnitEntity.INACTIVE);
        return orgUnits.save(c).getId();
    }

    private PermissionEntity permission(String code) {
        return permissions.findAll().stream().filter(p -> p.getCode().equals(code)).findFirst().orElseThrow();
    }

    private RoleEntity role(String tenantId, String code, boolean system, String... grants) {
        RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), tenantId, code, code);
        role.setSystem(system);
        for (String grant : grants) role.getPermissions().add(permission(grant));
        return roles.save(role);
    }

    private String user(String tenantId, String username, RoleEntity role) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@" + tenantId + ".example", passwordEncoder.encode("Pw-" + username + "-1!"));
        u.getRoles().add(role);
        return users.save(u).getId();
    }

    private static String assignments(Long version, String... roleAndUnit) {
        StringBuilder json = new StringBuilder("{\"expectedVersion\":" + version + ",\"assignments\":[");
        for (int i = 0; i < roleAndUnit.length; i += 2) {
            if (i > 0) json.append(',');
            json.append("{\"roleCode\":\"").append(roleAndUnit[i]).append("\",\"orgUnitId\":\"").append(roleAndUnit[i + 1]).append("\"}");
        }
        return json.append("]}").toString();
    }

    private String bearer(String userId) {
        String tenant = users.findById(userId).orElseThrow().getTenantId();
        Instant now = Instant.now();
        return "Bearer " + Jwts.builder()
                .header().keyId(keys.getKeyId()).type("at+jwt").and()
                .issuer(ISSUER).subject(userId).audience().add("auth-api").and()
                .claim("tenant_id", tenant).claim("sid", UUID.randomUUID().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now)).expiration(Date.from(now.plusSeconds(300)))
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    private MockHttpServletRequestBuilder get(String path, String userId) {
        return request(HttpMethod.GET, path).header(HttpHeaders.AUTHORIZATION, bearer(userId));
    }

    private MockHttpServletRequestBuilder putJson(String path, String json, String userId) {
        return request(HttpMethod.PUT, path).contentType(MediaType.APPLICATION_JSON).content(json)
                .header(HttpHeaders.AUTHORIZATION, bearer(userId));
    }

    private MockHttpServletRequestBuilder postJson(String path, String json, String userId) {
        return request(HttpMethod.POST, path).contentType(MediaType.APPLICATION_JSON).content(json)
                .header(HttpHeaders.AUTHORIZATION, bearer(userId));
    }

    private MvcResult expect(MockHttpServletRequestBuilder call, int expected) throws Exception {
        MvcResult result = mvc.perform(call).andReturn();
        assertThat(result.getResponse().getStatus())
                .as(result.getRequest().getMethod() + " " + result.getRequest().getRequestURI() + " -> "
                        + result.getResponse().getContentAsString())
                .isEqualTo(expected);
        return result;
    }

    private static String body(MvcResult result) throws Exception {
        return result.getResponse().getContentAsString();
    }

}
