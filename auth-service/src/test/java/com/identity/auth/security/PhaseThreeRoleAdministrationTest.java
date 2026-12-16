package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;

import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionAuditLogRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.entity.RefreshTokenEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.CatalogSynchronizer;
import com.identity.auth.infrastructure.security.authz.PlatformTenantSynchronizer;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.authz.RoleAdministrationService;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.Jwts;
import jakarta.servlet.Filter;

/**
 * Phase 3: tenant role administration through the permission matrix and the user screens. ADMIN is the tenant's
 * system role (holds everything, never edited); everyone else can grant, revoke, assign and act only within what
 * they hold themselves (D15). Every change is versioned, audited and refused when stale.
 */
@SpringBootTest
@ActiveProfiles("test")
@ExtendWith(OutputCaptureExtension.class)
class PhaseThreeRoleAdministrationTest {

    static final String ISSUER = "https://auth.company.com";
    static final String TENANT_A = "p3-tenant-a";
    static final String TENANT_B = "p3-tenant-b";
    static final String PLATFORM = "platform-tenant";

    @Autowired WebApplicationContext context;
    @Autowired RsaKeyProvider keys;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataPermissionRepository permissions;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired SpringDataPasswordResetTokenRepository resetTokens;
    @Autowired SpringDataPermissionAuditLogRepository audit;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired PolicyVersionService versions;
    @Autowired CatalogSynchronizer synchronizer;
    @Autowired PlatformTenantSynchronizer platformSync;
    @Autowired AuthorizationContextService contexts;
    @Autowired RoleAdministrationService administration;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager transactionManager;

    MockMvc mvc;
    String admin;
    String manager;
    String teacher;
    String teacher2;
    RoleEntity adminRole;
    RoleEntity managerRole;
    RoleEntity teacherRole;
    RoleEntity foreignRole;

    static final String[] MANAGER_GRANTS = {
            "AUTHZ_ADMIN.ACCESS", "AUTHZ_ADMIN.ROLE_VIEW", "AUTHZ_ADMIN.ROLE_UPDATE", "AUTHZ_ADMIN.ROLE_CREATE",
            "USER_ADMIN.ACCESS", "USER_ADMIN.UPDATE", "USER_ADMIN.STATUS", "USER_ADMIN.PASSWORD_RESET",
            "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "TIMESHEET.CREATE"};

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();
        resetTokens.deleteAll();
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
        tenants.deleteAll();
        audit.deleteAll();
        jdbc.update("DELETE FROM AuthorizationPolicyVersions");
        synchronizer.sync();

        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "p3-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "p3-b", "ACTIVE"));
        tenants.save(new TenantEntity(PLATFORM, "Platform", "p3-platform", "ACTIVE"));
        platformSync.sync();

        adminRole = role(TENANT_A, "ADMIN", true);
        managerRole = role(TENANT_A, "MANAGER", false, MANAGER_GRANTS);
        teacherRole = role(TENANT_A, "TEACHER", false, "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS");
        foreignRole = role(TENANT_B, "TEACHER", false, "TIMESHEET.ACCESS");
        admin = user(TENANT_A, "admin", adminRole);
        manager = user(TENANT_A, "manager", managerRole);
        teacher = user(TENANT_A, "teacher", teacherRole);
        teacher2 = user(TENANT_A, "teacher2", teacherRole);
    }

    // ------------------------------------------------------------------ the ADMIN system role

    @Test
    void theAdminSystemRoleHoldsEveryTenantPermissionAndNothingElse() {
        List<String> held = contexts.contextFor(admin, TENANT_A).permissions();
        assertThat(held).containsExactlyInAnyOrderElementsOf(contexts.allTenantPermissions());
        assertThat(held).noneMatch(p -> p.startsWith("PLATFORM."));

        // A platform tenant's ADMIN gets no business permissions (D14).
        RoleEntity platformAdmin = role(PLATFORM, "ADMIN", true);
        String root = user(PLATFORM, "root", platformAdmin);
        assertThat(contexts.contextFor(root, PLATFORM).permissions()).isEmpty();
        assertThat(tenants.findById(PLATFORM).orElseThrow().isPlatform()).isTrue();
        assertThat(tenants.findById(TENANT_A).orElseThrow().isPlatform()).isFalse();
    }

    @Test
    void systemRolesCanNeitherBeEditedNorDeletedNorCreated() throws Exception {
        long v = version();
        expect(putJson("/api/admin/authorization/roles/" + adminRole.getId() + "/permissions",
                "{\"expectedVersion\":" + v + ",\"permissions\":[]}", admin), 403);
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + adminRole.getId() + "?expectedVersion=" + v)
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 403);
        expect(putJson("/api/admin/roles/" + adminRole.getId(), "{\"name\":\"Boss\",\"permissionCodes\":[]}", admin), 403);
        expect(postJson("/api/admin/authorization/roles",
                "{\"expectedVersion\":" + v + ",\"code\":\"ADMIN\",\"name\":\"Second admin\",\"permissions\":[]}", admin), 403);
        expect(postJson("/api/admin/authorization/roles",
                "{\"expectedVersion\":" + v + ",\"code\":\"SYSTEM_ADMIN\",\"name\":\"x\",\"permissions\":[]}", admin), 403);
        assertThat(version()).isEqualTo(v);
    }

    /**
     * Existing databases flag built-in roles (DIRECTOR, ACCOUNTANT, ...) with IsSystem too. Only ADMIN holds everything
     * and is locked; a built-in role is edited and deleted like any other role.
     */
    @Test
    void builtInRolesOtherThanAdminAreConfiguredLikeAnyRole() throws Exception {
        RoleEntity director = role(TENANT_A, "DIRECTOR", true, "TIMESHEET.ACCESS");
        String json = body(expect(get("/api/admin/authorization/matrix", admin), 200));
        assertThat(json).contains("\"code\":\"DIRECTOR\",\"name\":\"DIRECTOR\",\"description\":null,\"system\":false,\"permissions\":[\"TIMESHEET.ACCESS\"]")
                .contains("\"code\":\"ADMIN\",\"name\":\"ADMIN\",\"description\":null,\"system\":true");

        String path = "/api/admin/authorization/roles/" + director.getId() + "/permissions";
        expect(putJson(path, perms(version(), "TIMESHEET.ACCESS", "TIMESHEET.VIEW"), admin), 200);
        assertThat(grantsOf(director)).containsExactlyInAnyOrder("TIMESHEET.ACCESS", "TIMESHEET.VIEW");
        // Its holders get exactly its grants, not everything.
        String dir = user(TENANT_A, "dir", director);
        assertThat(contexts.contextFor(dir, TENANT_A).permissions()).containsExactly("TIMESHEET.ACCESS", "TIMESHEET.VIEW");

        // A built-in role nobody holds can be deleted; one still held cannot.
        RoleEntity unused = role(TENANT_A, "ACCOUNTANT", true);
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + unused.getId() + "?expectedVersion=" + version())
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 200);
        assertThat(roles.findById(unused.getId()).orElseThrow().isDeleted()).isTrue();
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + director.getId() + "?expectedVersion=" + version())
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 400);
    }

    // ------------------------------------------------------------------ the matrix

    @Test
    void theMatrixShowsModulesRolesAndWhatTheCallerCanGrant() throws Exception {
        String json = body(expect(get("/api/admin/authorization/matrix", admin), 200));
        assertThat(json).contains("\"policyVersion\":" + version())
                .contains("\"code\":\"TIMESHEET\"").contains("\"code\":\"USER_ADMIN\"")
                .doesNotContain("PLATFORM.").doesNotContain("\"code\":\"PLATFORM\"");
        // Module access comes first in each module.
        assertThat(json.indexOf("\"TIMESHEET.ACCESS\"")).isLessThan(json.indexOf("\"TIMESHEET.VIEW\""));
        assertThat(list(json, "grantable")).containsExactlyInAnyOrderElementsOf(contexts.allTenantPermissions());

        String managerView = body(expect(get("/api/admin/authorization/matrix", manager), 200));
        assertThat(list(managerView, "grantable")).containsExactlyInAnyOrder(MANAGER_GRANTS);

        expect(get("/api/admin/authorization/matrix", teacher), 403);
    }

    // ------------------------------------------------------------------ escalation guard (D15)

    @Test
    void anAdministratorGrantsAndRevokesOnlyWhatTheyHold() throws Exception {
        String path = "/api/admin/authorization/roles/" + teacherRole.getId() + "/permissions";

        // PAYROLL.ACCESS is not the manager's to give.
        expect(putJson(path, perms(version(), "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS", "PAYROLL.ACCESS"), manager), 403);
        // STUDENT.ACCESS is not the manager's to take away either.
        expect(putJson(path, perms(version(), "TIMESHEET.ACCESS", "TIMESHEET.VIEW"), manager), 403);
        assertThat(grantsOf(teacherRole)).containsExactlyInAnyOrder("TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS");

        // Within what they hold: allowed, versioned and audited.
        long before = version();
        String saved = body(expect(putJson(path, perms(before, "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS", "TIMESHEET.CREATE"), manager), 200));
        assertThat(list(saved, "permissions")).contains("TIMESHEET.CREATE");
        assertThat(version()).isEqualTo(before + 1);
        assertThat(audit.findByTenantId(TENANT_A)).singleElement().satisfies(a -> {
            assertThat(a.getAction()).isEqualTo("ROLE_PERMISSIONS_SET");
            assertThat(a.getActorUserId()).isEqualTo(manager);
            assertThat(a.getTargetId()).isEqualTo(teacherRole.getId());
            assertThat(a.getDetails()).contains("added=[TIMESHEET.CREATE]");
            assertThat(a.getPolicyVersion()).isEqualTo(before + 1);
        });
    }

    @Test
    void aRoleCanBeCreatedOnlyWithPermissionsTheCreatorHolds() throws Exception {
        expect(postJson("/api/admin/authorization/roles",
                "{\"expectedVersion\":" + version() + ",\"code\":\"CLERK\",\"name\":\"Clerk\",\"permissions\":[\"PAYROLL.ACCESS\"]}", manager), 403);
        expect(postJson("/api/admin/authorization/roles",
                "{\"code\":\"CLERK\",\"name\":\"Clerk\",\"permissions\":[]}", manager), 400); // expectedVersion required
        String created = body(expect(postJson("/api/admin/authorization/roles",
                "{\"expectedVersion\":" + version() + ",\"code\":\"clerk\",\"name\":\"Clerk\",\"permissions\":[\"TIMESHEET.ACCESS\"]}", manager), 200));
        assertThat(created).contains("\"code\":\"CLERK\"").contains("\"system\":false");
    }

    @Test
    void platformInactiveAndUnknownCodesAreNeverGrantable() throws Exception {
        String path = "/api/admin/authorization/roles/" + teacherRole.getId() + "/permissions";
        legacyCode("student:write");
        for (String code : new String[]{"PLATFORM.TENANT_VIEW", "student:write", "NOT.IMPLEMENTED"}) {
            expect(putJson(path, perms(version(), "TIMESHEET.ACCESS", code), admin), 400);
        }
        assertThat(grantsOf(teacherRole)).containsExactlyInAnyOrder("TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS");
    }

    @Test
    void aRoleBeyondTheirOwnCannotBeAssignedOrRemoved() throws Exception {
        // ADMIN holds everything: only someone holding everything may assign it.
        expect(putJson("/api/admin/users/" + teacher, "{\"roleCodes\":[\"ADMIN\"]}", manager), 403);
        // The manager holds everything the TEACHER role holds except STUDENT.ACCESS: assigning it is refused too.
        expect(putJson("/api/admin/users/" + manager, "{\"roleCodes\":[\"MANAGER\",\"TEACHER\"]}", manager), 403);
        assertThat(rolesOf(teacher)).containsExactly("TEACHER");

        // A role within the manager's own permissions can be assigned.
        role(TENANT_A, "VIEWER", false, "TIMESHEET.ACCESS", "TIMESHEET.VIEW");
        expect(putJson("/api/admin/users/" + teacher2, "{\"roleCodes\":[\"TEACHER\",\"VIEWER\"]}", manager), 403); // teacher2 holds STUDENT.ACCESS
        expect(putJson("/api/admin/users/" + teacher2, "{\"roleCodes\":[\"TEACHER\",\"VIEWER\"]}", admin), 200);
    }

    @Test
    void anAdministratorsPasswordResetFollowsThePolicyAndEndsEverySession() throws Exception {
        refreshTokens.save(new RefreshTokenEntity(UUID.randomUUID().toString(), teacher2, "hash-laptop", "family-laptop",
                Instant.now().plusSeconds(3600)));
        refreshTokens.save(new RefreshTokenEntity(UUID.randomUUID().toString(), teacher2, "hash-phone", "family-phone",
                Instant.now().plusSeconds(3600)));

        expect(putJson("/api/admin/users/" + teacher2 + "/password", "{\"newPassword\":\"12345678\"}", admin), 400);
        expect(putJson("/api/admin/users/" + teacher2 + "/password", "{\"newPassword\":\"Kx-reset-77!\"}", admin), 200);

        assertThat(refreshTokens.findAll()).filteredOn(t -> t.getUserId().equals(teacher2))
                .hasSize(2).allMatch(RefreshTokenEntity::isRevoked);
    }

    @Test
    void theColleagueDirectoryCarriesNoContactDetails() throws Exception {
        String directory = body(expect(get("/api/admin/users/directory", teacher), 200));
        assertThat(directory).contains("\"username\":\"teacher2\"")
                .doesNotContain("\"email\"").doesNotContain("phoneNumber").doesNotContain("address")
                .doesNotContain("\"permissions\"").doesNotContain("passwordHash");

        // The full list (for administrators) carries contact details but never a role's permissions or a hash.
        String full = body(expect(get("/api/admin/users", admin), 200));
        assertThat(full).contains("\"email\"").doesNotContain("\"permissions\"").doesNotContain("passwordHash");
    }

    @Test
    void aMorePowerfulUserCannotBeManaged(CapturedOutput output) throws Exception {
        expect(putJson("/api/admin/users/" + admin + "/password", "{\"newPassword\":\"Takeover-Pass-123\"}", manager), 403);
        expect(putJson("/api/admin/users/" + admin + "/status", "{\"enabled\":false}", manager), 403);
        expect(putJson("/api/admin/users/" + admin, "{\"firstName\":\"x\"}", manager), 403);
        assertThat(users.findById(admin).orElseThrow().isEnabled()).isTrue();
        assertThat(passwordEncoder.matches("Pw-admin-1!", users.findById(admin).orElseThrow().getPasswordHash())).isTrue();

        // Refusals are logged with actor, action and reason, never with the request body.
        assertThat(output.getAll()).contains("Refused USER_PASSWORD_RESET by user " + manager)
                .doesNotContain("Takeover-Pass-123");
    }

    @Test
    void anotherTenantsRoleOrUserCannotBeTouched() throws Exception {
        long v = version();
        expect(putJson("/api/admin/authorization/roles/" + foreignRole.getId() + "/permissions", perms(v, "TIMESHEET.ACCESS"), admin), 403);
        String foreignUser = user(TENANT_B, "bob", foreignRole);
        expect(putJson("/api/admin/users/" + foreignUser + "/status", "{\"enabled\":false}", admin), 403);
        expect(putJson("/api/admin/users/" + foreignUser + "/password", "{\"newPassword\":\"Pw-123456!\"}", admin), 403);
        assertThat(users.findById(foreignUser).orElseThrow().isEnabled()).isTrue();
        assertThat(audit.findByTenantId(TENANT_B)).isEmpty();
    }

    // ------------------------------------------------------------------ last administrator

    @Test
    void theLastAdministratorCannotBeRemoved() throws Exception {
        long v = version();
        expect(putJson("/api/admin/users/" + admin, "{\"roleCodes\":[\"TEACHER\"]}", admin), 400);
        expect(putJson("/api/admin/users/" + admin + "/status", "{\"enabled\":false}", admin), 400);
        expect(request(HttpMethod.DELETE, "/api/admin/users/" + admin).header(HttpHeaders.AUTHORIZATION, bearer(admin)), 400);
        assertThat(rolesOf(admin)).containsExactly("ADMIN");
        assertThat(users.findById(admin).orElseThrow().isEnabled()).isTrue();
        assertThat(version()).isEqualTo(v);
        assertThat(audit.findByTenantId(TENANT_A)).isEmpty();
    }

    // ------------------------------------------------------------------ concurrency, audit, atomicity

    @Test
    void aStaleEditIsRefusedWith409AndChangesNothing() throws Exception {
        long loaded = version();
        String path = "/api/admin/authorization/roles/" + teacherRole.getId() + "/permissions";
        expect(putJson(path, perms(loaded, "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS", "TIMESHEET.CREATE"), admin), 200);

        // A second administrator saves a matrix loaded before that change.
        MvcResult stale = expect(putJson(path, perms(loaded, "TIMESHEET.ACCESS"), admin), 409);
        assertThat(body(stale)).contains("\"currentVersion\":\"" + (loaded + 1) + "\"");
        assertThat(grantsOf(teacherRole)).contains("TIMESHEET.CREATE", "STUDENT.ACCESS");
        assertThat(audit.findByTenantId(TENANT_A)).hasSize(1);
    }

    @Test
    void theAuditRowAndTheVersionExistOnlyTogetherWithTheChange() {
        long before = version();
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        assertThatThrownBy(() -> tx.executeWithoutResult(status -> {
            administration.commit(new RoleAdministrationService.Actor(admin, TENANT_A, Set.of()), "ROLE_UPDATE", "ROLE",
                    teacherRole.getId(), "test");
            throw new IllegalStateException("the change fails after its audit row was written");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(version()).isEqualTo(before);
        assertThat(audit.findByTenantId(TENANT_A)).isEmpty();
    }

    @Test
    void theAuditHistoryIsAvailableToHoldersOfAuditView() throws Exception {
        expect(putJson("/api/admin/authorization/roles/" + teacherRole.getId() + "/permissions",
                perms(version(), "TIMESHEET.ACCESS"), admin), 200);
        String history = body(expect(get("/api/admin/authorization/audit", admin), 200));
        assertThat(history).contains("ROLE_PERMISSIONS_SET").doesNotContain("@");
        expect(get("/api/admin/authorization/audit", manager), 403);
    }

    @Test
    void aRoleCanBeDeletedOnlyWhenNobodyHoldsIt() throws Exception {
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + teacherRole.getId() + "?expectedVersion=" + version())
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 400);
        RoleEntity empty = role(TENANT_A, "TEMP", false, "TIMESHEET.ACCESS");
        expect(request(HttpMethod.DELETE, "/api/admin/authorization/roles/" + empty.getId() + "?expectedVersion=" + version())
                .header(HttpHeaders.AUTHORIZATION, bearer(admin)), 200);
        assertThat(roles.findById(empty.getId()).orElseThrow().isDeleted()).isTrue();
    }

    // ------------------------------------------------------------------ Auth service's own endpoints use permissions

    @Test
    void userAdministrationFollowsPermissionsNotRoleNames() throws Exception {
        // A teacher holds no USER_ADMIN permission: refused, although the endpoint used to check only the role.
        expect(putJson("/api/admin/users/" + teacher2 + "/status", "{\"enabled\":false}", teacher), 403);
        // The manager holds USER_ADMIN.STATUS and everything a viewer holds: allowed. (Teachers hold STUDENT.ACCESS,
        // which the manager lacks, so they stay out of the manager's reach.)
        String viewer = user(TENANT_A, "viewer", role(TENANT_A, "VIEWER", false, "TIMESHEET.ACCESS", "TIMESHEET.VIEW"));
        expect(putJson("/api/admin/users/" + viewer + "/status", "{\"enabled\":false}", manager), 200);
        expect(putJson("/api/admin/users/" + teacher2 + "/status", "{\"enabled\":false}", manager), 403);
        // ...but has no USER_ADMIN.CREATE.
        expect(postJson("/api/admin/users", "{\"username\":\"new\",\"password\":\"New-pass-1!\",\"roleCodes\":[\"TEACHER\"]}", manager), 403);
        // Every member reads the colleague directory (teacher pickers); the full list with contact details needs
        // USER_ADMIN.VIEW.
        expect(get("/api/admin/users/directory", teacher), 200);
        expect(get("/api/admin/users", teacher), 403);
    }

    @Test
    void aRoleIsRenamedWithItsVersionAndAuditButAdminStaysLocked() throws Exception {
        long v = version();
        String path = "/api/admin/authorization/roles/" + teacherRole.getId();
        expect(putJson(path, "{\"name\":\"Giáo viên\"}", admin), 400); // expectedVersion required
        String saved = body(expect(putJson(path, "{\"expectedVersion\":" + v + ",\"name\":\"Giáo viên\",\"description\":\"Dạy lớp\"}", admin), 200));
        assertThat(saved).contains("Giáo viên");
        assertThat(roles.findById(teacherRole.getId()).orElseThrow().getDescription()).isEqualTo("Dạy lớp");
        assertThat(grantsOf(teacherRole)).containsExactlyInAnyOrder("TIMESHEET.ACCESS", "TIMESHEET.VIEW", "STUDENT.ACCESS");
        assertThat(version()).isEqualTo(v + 1);
        expect(putJson(path, "{\"expectedVersion\":" + v + ",\"name\":\"Stale\"}", admin), 409);
        expect(putJson("/api/admin/authorization/roles/" + adminRole.getId(), "{\"expectedVersion\":" + version() + ",\"name\":\"Boss\"}", admin), 403);
        expect(putJson(path, "{\"expectedVersion\":" + version() + ",\"name\":\"x\"}", teacher), 403);
    }

    @Test
    void everyMemberCanAskWhichAdministrationScreensTheyMayUse() throws Exception {
        assertThat(list(body(expect(get("/api/admin/authorization/me", teacher), 200)), "permissions")).isEmpty();
        assertThat(body(expect(get("/api/admin/authorization/me", admin), 200))).contains("\"platformAdmin\":false");
        String root = user(PLATFORM, "root", role(PLATFORM, "SYSTEM_ADMIN", false));
        assertThat(body(expect(get("/api/admin/authorization/me", root), 200))).contains("\"platformAdmin\":true");
        assertThat(list(body(expect(get("/api/admin/authorization/me", manager), 200)), "permissions")).containsExactlyInAnyOrder(
                "AUTHZ_ADMIN.ACCESS", "AUTHZ_ADMIN.ROLE_VIEW", "AUTHZ_ADMIN.ROLE_UPDATE", "AUTHZ_ADMIN.ROLE_CREATE",
                "USER_ADMIN.ACCESS", "USER_ADMIN.UPDATE", "USER_ADMIN.STATUS", "USER_ADMIN.PASSWORD_RESET");
        assertThat(list(body(expect(get("/api/admin/authorization/me", admin), 200)), "permissions"))
                .contains("USER_ADMIN.CREATE", "AUTHZ_ADMIN.AUDIT_VIEW").noneMatch(p -> p.startsWith("TIMESHEET."));
    }

    // ------------------------------------------------------------------ helpers

    /** A legacy (non-catalog) code, found or created: the in-memory database is shared by the test classes. */
    private PermissionEntity legacyCode(String code) {
        return permissions.findAll().stream().filter(p -> p.getCode().equals(code)).findFirst()
                .orElseGet(() -> permissions.save(new PermissionEntity(UUID.randomUUID().toString(), code,
                        code.substring(0, code.indexOf(':')), code.substring(code.indexOf(':') + 1))));
    }

    private RoleEntity role(String tenantId, String code, boolean system, String... grants) {
        RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), tenantId, code, code);
        role.setSystem(system);
        for (String grant : grants) {
            role.getPermissions().add(permissions.findAll().stream().filter(p -> p.getCode().equals(grant)).findFirst().orElseThrow());
        }
        return roles.save(role);
    }

    private String user(String tenantId, String username, RoleEntity role) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@" + tenantId + ".example", passwordEncoder.encode("Pw-" + username + "-1!"));
        u.getRoles().add(role);
        return users.save(u).getId();
    }

    private List<String> grantsOf(RoleEntity role) {
        return roles.findById(role.getId()).orElseThrow().getPermissions().stream().map(PermissionEntity::getCode).toList();
    }

    private List<String> rolesOf(String userId) {
        return users.findById(userId).orElseThrow().getRoles().stream().map(RoleEntity::getCode).sorted().toList();
    }

    private long version() {
        return versions.current(TENANT_A);
    }

    private static String perms(long version, String... codes) {
        return "{\"expectedVersion\":" + version + ",\"permissions\":["
                + String.join(",", java.util.Arrays.stream(codes).map(c -> "\"" + c + "\"").toList()) + "]}";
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

    private static List<String> list(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        String inner = m.group(1).trim();
        if (inner.isEmpty()) return List.of();
        return java.util.Arrays.stream(inner.split(",")).map(s -> s.trim().replace("\"", "")).toList();
    }
}
