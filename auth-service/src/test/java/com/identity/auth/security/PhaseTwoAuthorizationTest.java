package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;

import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.ServiceClientEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataServiceClientRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.CatalogSynchronizer;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.Filter;

/**
 * Phase 2: the permission catalog in the database, the per-tenant policy version, and the internal authorization
 * API the business API enforces from.
 */
@SpringBootTest
@ActiveProfiles("test")
class PhaseTwoAuthorizationTest {

    static final String ISSUER = "https://auth.company.com";
    static final String TENANT_A = "p2-tenant-a";
    static final String TENANT_B = "p2-tenant-b";
    static final String INACTIVE = "p2-tenant-off";
    static final String PLATFORM = "platform-tenant";
    static final String SECRET = "p2-client-secret";

    @Autowired WebApplicationContext context;
    @Autowired RsaKeyProvider keys;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataPermissionRepository permissions;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired SpringDataPasswordResetTokenRepository resetTokens;
    @Autowired SpringDataServiceClientRepository serviceClients;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired PolicyVersionService versions;
    @Autowired CatalogSynchronizer synchronizer;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager transactionManager;

    MockMvc mvc;
    String alice;   // tenant A: TEACHER + REVIEWER
    String admin;   // tenant A: ADMIN
    String dave;    // tenant A: disabled
    String eve;     // inactive tenant
    String sysadmin; // platform tenant
    String teacherRoleId;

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
        serviceClients.deleteAll();
        jdbc.update("DELETE FROM AuthorizationPolicyVersions");
        synchronizer.sync();

        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "p2-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "p2-b", "ACTIVE"));
        tenants.save(new TenantEntity(INACTIVE, "Off", "p2-off", "INACTIVE"));
        tenants.save(new TenantEntity(PLATFORM, "Platform", "p2-platform", "ACTIVE"));

        RoleEntity teacher = role(TENANT_A, "TEACHER", "TIMESHEET.ACCESS", "TIMESHEET.VIEW", "TIMESHEET.CREATE");
        teacherRoleId = teacher.getId();
        RoleEntity reviewer = role(TENANT_A, "REVIEWER", "TIMESHEET.ACCESS", "STUDENT.ACCESS", "STUDENT.VIEW");
        RoleEntity adminA = role(TENANT_A, "ADMIN", "USER_ADMIN.ACCESS");
        RoleEntity foreign = role(TENANT_B, "TEACHER", "PAYROLL.ACCESS", "PAYROLL.SALARY_RATE_VIEW");
        RoleEntity off = role(INACTIVE, "TEACHER", "TIMESHEET.ACCESS");
        RoleEntity systemAdmin = role(PLATFORM, "SYSTEM_ADMIN");

        alice = user(TENANT_A, "alice", true, teacher, reviewer);
        admin = user(TENANT_A, "admin", true, adminA);
        dave = user(TENANT_A, "dave", false, teacher);
        eve = user(INACTIVE, "eve", true, off);
        sysadmin = user(PLATFORM, "root", true, systemAdmin);
        // A role of another tenant attached to alice by direct SQL: must count for nothing.
        jdbc.update("INSERT INTO UserRoles (UserId, RoleId) VALUES (?, ?)", alice, foreign.getId());

        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "core-platform",
                passwordEncoder.encode(SECRET), "authz.context.read authz.version.read", "business API"));
        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "version-only",
                passwordEncoder.encode(SECRET), "authz.version.read", "no context scope"));
        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "directory-only",
                passwordEncoder.encode(SECRET), "directory.read", "no authz scope"));
    }

    // ------------------------------------------------------------------ catalog

    @Test
    void catalogSyncActivatesExactlyTheCatalogCodes() {
        PermissionEntity legacy = legacyCode("timesheet:read");
        legacy.setActive(true);
        permissions.save(legacy);
        long before = currentVersion(TENANT_A);

        assertThat(synchronizer.sync()).isEqualTo(1);
        assertThat(currentVersion(TENANT_A)).as("a catalog change refreshes every tenant").isEqualTo(before + 1);

        List<PermissionEntity> all = permissions.findAll();
        assertThat(all).filteredOn(PermissionEntity::isActive).extracting(PermissionEntity::getCode)
                .containsExactlyInAnyOrderElementsOf(synchronizer.catalog().entries().keySet());
        assertThat(all).filteredOn(p -> p.getCode().equals("timesheet:read")).singleElement()
                .satisfies(p -> assertThat(p.isActive()).isFalse());
        PermissionEntity finalize = all.stream().filter(p -> p.getCode().equals("TIMESHEET.FINALIZE")).findFirst().orElseThrow();
        assertThat(finalize.getModuleCode()).isEqualTo("TIMESHEET");
        assertThat(finalize.getKind()).isEqualTo("ACTION");
        assertThat(finalize.getScope()).isEqualTo("TENANT");
        assertThat(finalize.isHighRisk()).isTrue();
        assertThat(all).filteredOn(p -> p.getCode().equals("PLATFORM.TENANT_VIEW")).singleElement()
                .satisfies(p -> assertThat(p.getScope()).isEqualTo("PLATFORM"));

        // Idempotent: nothing changes, so no version moves.
        assertThat(synchronizer.sync()).isZero();
        assertThat(currentVersion(TENANT_A)).isEqualTo(before + 1);
    }

    @Test
    void catalogSyncNeverTouchesGrants() {
        long grants = jdbc.queryForObject("SELECT COUNT(*) FROM RolePermissions", Long.class);
        permissions.findAll().forEach(p -> { p.setDescription("stale"); permissions.save(p); });
        synchronizer.sync();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM RolePermissions", Long.class)).isEqualTo(grants);
    }

    // ------------------------------------------------------------------ version endpoint

    @Test
    void versionEndpointNeedsAServiceTokenWithItsScope() throws Exception {
        String path = "/internal/authz/tenants/" + TENANT_A + "/version";
        expect(get(path), 401);
        expect(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + subjectToken(alice, TENANT_A)), 401);
        expect(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken("directory-only", "directory.read")), 403);

        MvcResult ok = expect(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken("version-only", "authz.version.read")), 200);
        assertThat(ok.getResponse().getHeader(HttpHeaders.CACHE_CONTROL)).contains("no-store");
        assertThat(body(ok)).contains("\"tenantId\":\"" + TENANT_A + "\"").contains("\"version\":" + currentVersion(TENANT_A));

        expect(get("/internal/authz/tenants/" + "x".repeat(40) + "/version")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken("version-only", "authz.version.read")), 400);
    }

    @Test
    void contextNeedsTheContextScope() throws Exception {
        expect(context(serviceToken("version-only", "authz.version.read"), subjectToken(alice, TENANT_A)), 403);
        expect(post("/internal/authz/context", "{\"subjectToken\":\"" + subjectToken(alice, TENANT_A) + "\"}")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + subjectToken(alice, TENANT_A)), 401);
    }

    // ------------------------------------------------------------------ effective context

    @Test
    void contextIsTheUnionOfTheUsersRolesInItsOwnTenant() throws Exception {
        // A legacy (inactive) code and a platform code on alice's role: neither may count.
        RoleEntity teacher = roles.findById(teacherRoleId).orElseThrow();
        teacher.getPermissions().add(code("PLATFORM.TENANT_VIEW"));
        PermissionEntity legacy = legacyCode("student:write");
        teacher.getPermissions().add(permissions.save(legacy));
        roles.save(teacher);
        // A deleted role of her own tenant: must count for nothing.
        RoleEntity deleted = role(TENANT_A, "OLD", "PAYROLL.ACCESS");
        deleted.setDeleted(true);
        roles.save(deleted);
        jdbc.update("INSERT INTO UserRoles (UserId, RoleId) VALUES (?, ?)", alice, deleted.getId());

        String json = body(expect(context(serviceToken("core-platform", "authz.context.read"), subjectToken(alice, TENANT_A)), 200));

        assertThat(field(json, "userId")).isEqualTo(alice);
        assertThat(field(json, "tenantId")).isEqualTo(TENANT_A);
        assertThat(json).contains("\"userActive\":true").contains("\"tenantActive\":true")
                .contains("\"version\":" + currentVersion(TENANT_A));
        assertThat(list(json, "permissions")).containsExactly(
                "STUDENT.ACCESS", "STUDENT.VIEW", "TIMESHEET.ACCESS", "TIMESHEET.CREATE", "TIMESHEET.VIEW");
        assertThat(list(json, "roles")).containsExactly("REVIEWER", "TEACHER");
        assertThat(json).doesNotContain("alice").doesNotContain("@");
    }

    @Test
    void aUserWithNoMappedRoleGetsNothing() throws Exception {
        RoleEntity empty = role(TENANT_A, "DIRECTOR");
        String carol = user(TENANT_A, "carol", true, empty);
        String json = body(expect(context(serviceToken("core-platform", "authz.context.read"), subjectToken(carol, TENANT_A)), 200));
        assertThat(list(json, "permissions")).isEmpty();
    }

    @Test
    void inactiveUsersAndTenantsHaveNoPermissions() throws Exception {
        String service = serviceToken("core-platform", "authz.context.read");
        String disabled = body(expect(context(service, subjectToken(dave, TENANT_A)), 200));
        assertThat(disabled).contains("\"userActive\":false");
        assertThat(list(disabled, "permissions")).isEmpty();

        String off = body(expect(context(service, subjectToken(eve, INACTIVE)), 200));
        assertThat(off).contains("\"tenantActive\":false");
        assertThat(list(off, "permissions")).isEmpty();

        // A token whose tenant is not the user's: the user is not active there.
        String mismatch = body(expect(context(service, subjectToken(alice, TENANT_B)), 200));
        assertThat(mismatch).contains("\"userActive\":false");
        assertThat(list(mismatch, "permissions")).isEmpty();
    }

    @Test
    void onlyAValidBusinessApiUserTokenIsASubject() throws Exception {
        String service = serviceToken("core-platform", "authz.context.read");
        Instant now = Instant.now();
        String adminAudience = userToken(alice, TENANT_A).audience().add("auth-api").and()
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
        String expired = userToken(alice, TENANT_A).audience().add("core-platform-api").and()
                .issuedAt(Date.from(now.minusSeconds(900))).expiration(Date.from(now.minusSeconds(300)))
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();

        for (String subject : new String[]{adminAudience, expired, service, "not-a-jwt", ""}) {
            MvcResult result = expect(context(service, subject), 400);
            assertThat(body(result)).contains("invalid_subject_token");
        }
        expect(post("/internal/authz/context", "{}").header(HttpHeaders.AUTHORIZATION, "Bearer " + service), 400);
    }

    // ------------------------------------------------------------------ version increments

    @Test
    void adminChangesIncrementOnlyTheirTenantsVersion() throws Exception {
        long a = currentVersion(TENANT_A);
        long b = currentVersion(TENANT_B);
        String adminToken = "Bearer " + adminToken(admin, TENANT_A);

        expect(put("/api/admin/roles/" + teacherRoleId, "{\"name\":\"Teacher\",\"permissionCodes\":[\"TIMESHEET.ACCESS\"]}")
                .header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        assertThat(currentVersion(TENANT_A)).isEqualTo(a + 1);

        expect(put("/api/admin/users/" + alice + "/status", "{\"enabled\":false}").header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        assertThat(currentVersion(TENANT_A)).isEqualTo(a + 2);

        expect(post("/api/admin/roles", "{\"code\":\"AUDITOR\",\"name\":\"Auditor\",\"permissionCodes\":[]}")
                .header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        expect(put("/api/admin/users/" + alice, "{\"firstName\":\"A\",\"roleCodes\":[\"AUDITOR\"]}")
                .header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        expect(request(HttpMethod.DELETE, "/api/admin/users/" + dave).header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        assertThat(currentVersion(TENANT_A)).isEqualTo(a + 5);
        assertThat(currentVersion(TENANT_B)).isEqualTo(b);
    }

    @Test
    void platformChangesIncrementTheTargetTenantsVersion() throws Exception {
        long b = currentVersion(TENANT_B);
        String root = "Bearer " + adminToken(sysadmin, PLATFORM);
        expect(put("/api/platform/tenants/" + TENANT_B + "/status", "{\"status\":\"INACTIVE\"}").header(HttpHeaders.AUTHORIZATION, root), 200);
        assertThat(currentVersion(TENANT_B)).isEqualTo(b + 1);
    }

    @Test
    void aVersionIncrementOnlyExistsTogetherWithItsChange() {
        long before = currentVersion(TENANT_A);
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        assertThatThrownBy(() -> tx.executeWithoutResult(status -> {
            versions.changed(TENANT_A);
            throw new IllegalStateException("the change fails");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(currentVersion(TENANT_A)).as("rolled back together").isEqualTo(before);

        assertThatThrownBy(() -> versions.changed(TENANT_A))
                .as("never outside the change's transaction").isInstanceOf(IllegalTransactionStateException.class);
    }

    @Test
    void contextAndVersionAreReadInOneRepeatableReadSnapshot() throws Exception {
        Transactional tx = AuthorizationContextService.class
                .getMethod("contextFor", String.class, String.class).getAnnotation(Transactional.class);
        assertThat(tx).isNotNull();
        assertThat(tx.isolation()).isEqualTo(Isolation.REPEATABLE_READ);
        assertThat(tx.readOnly()).isTrue();
    }

    // ------------------------------------------------------------------ no implicit grants

    @Test
    void rolesCreatedOnTheFlyStartWithoutPermissions() throws Exception {
        String adminToken = "Bearer " + adminToken(admin, TENANT_A);
        expect(post("/api/admin/users", "{\"username\":\"frank\",\"password\":\"Kx-manager-1!\",\"roleCodes\":[\"MANAGER\"]}")
                .header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        assertThat(roles.findByTenantIdAndCode(TENANT_A, "MANAGER").orElseThrow().getPermissions()).isEmpty();

        String root = "Bearer " + adminToken(sysadmin, PLATFORM);
        String created = body(expect(post("/api/platform/tenants", "{\"name\":\"New\",\"slug\":\"p2-new\"}")
                .header(HttpHeaders.AUTHORIZATION, root), 200));
        String newTenant = field(created, "id");
        assertThat(roles.findByTenantIdAndCode(newTenant, "ADMIN").orElseThrow().getPermissions()).isEmpty();
        assertThat(currentVersion(newTenant)).isEqualTo(1);

        expect(post("/api/platform/tenants/" + newTenant + "/users",
                "{\"username\":\"t1\",\"password\":\"Kx-teacher-9!\",\"roleCode\":\"TEACHER\"}").header(HttpHeaders.AUTHORIZATION, root), 200);
        assertThat(roles.findByTenantIdAndCode(newTenant, "TEACHER").orElseThrow().getPermissions()).isEmpty();
    }

    @Test
    void aTenantCanGrantOnlyActiveTenantCatalogCodes() throws Exception {
        legacyCode("classroom:write");
        String adminToken = "Bearer " + adminToken(admin, TENANT_A);
        // Phase 3: a code that cannot be granted is refused outright (400) and nothing changes.
        for (String code : new String[]{"PLATFORM.TENANT_VIEW", "classroom:write", "NO.SUCH"}) {
            expect(put("/api/admin/roles/" + teacherRoleId,
                    "{\"name\":\"Teacher\",\"permissionCodes\":[\"" + code + "\",\"TIMESHEET.VIEW\"]}")
                    .header(HttpHeaders.AUTHORIZATION, adminToken), 400);
        }
        expect(put("/api/admin/roles/" + teacherRoleId, "{\"name\":\"Teacher\",\"permissionCodes\":[\"TIMESHEET.VIEW\"]}")
                .header(HttpHeaders.AUTHORIZATION, adminToken), 200);
        assertThat(roles.findById(teacherRoleId).orElseThrow().getPermissions())
                .extracting(PermissionEntity::getCode).containsExactly("TIMESHEET.VIEW");

        String listed = body(expect(get("/api/admin/permissions").header(HttpHeaders.AUTHORIZATION, adminToken), 200));
        assertThat(listed).contains("\"TIMESHEET.VIEW\"").doesNotContain("PLATFORM.").doesNotContain("classroom:write");
    }

    // ------------------------------------------------------------------ helpers

    /** A legacy (non-catalog) code, found or created: the in-memory database is shared by the test classes. */
    private PermissionEntity legacyCode(String code) {
        return permissions.findAll().stream().filter(p -> p.getCode().equals(code)).findFirst()
                .orElseGet(() -> permissions.save(new PermissionEntity(UUID.randomUUID().toString(), code,
                        code.substring(0, code.indexOf(':')), code.substring(code.indexOf(':') + 1))));
    }

    private RoleEntity role(String tenantId, String code, String... grants) {
        RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), tenantId, code, code);
        role.setSystem("ADMIN".equals(code)); // Phase 3: the tenant's ADMIN is the system role
        for (String grant : grants) role.getPermissions().add(code(grant));
        return roles.save(role);
    }

    private PermissionEntity code(String code) {
        return permissions.findAll().stream().filter(p -> p.getCode().equals(code)).findFirst().orElseThrow();
    }

    private String user(String tenantId, String username, boolean enabled, RoleEntity... userRoles) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@" + tenantId + ".example", passwordEncoder.encode("Pw-" + username + "-1!"));
        for (RoleEntity r : userRoles) u.getRoles().add(r);
        u.setEnabled(enabled);
        return users.save(u).getId();
    }

    private long currentVersion(String tenantId) {
        return versions.current(tenantId);
    }

    private JwtBuilder userToken(String subject, String tenantId) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(keys.getKeyId()).type("at+jwt").and()
                .issuer(ISSUER)
                .subject(subject)
                .claim("tenant_id", tenantId)
                .claim("sid", UUID.randomUUID().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(300)));
    }

    private String subjectToken(String subject, String tenantId) {
        return userToken(subject, tenantId).audience().add("core-platform-api").and()
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    private String adminToken(String subject, String tenantId) {
        return userToken(subject, tenantId).audience().add("auth-api").and()
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    private String serviceToken(String clientId, String scope) throws Exception {
        String basic = "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
        MvcResult result = expect(request(HttpMethod.POST, "/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .content("grant_type=client_credentials&scope=" + scope.replace(" ", "+"))
                .header(HttpHeaders.AUTHORIZATION, basic), 200);
        return field(body(result), "access_token");
    }

    private MockHttpServletRequestBuilder context(String serviceToken, String subject) {
        return post("/internal/authz/context", "{\"subjectToken\":\"" + subject + "\"}")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken);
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

    private static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }

    private static List<String> list(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        String inner = m.group(1).trim();
        if (inner.isEmpty()) return List.of();
        return java.util.Arrays.stream(inner.split(",")).map(s -> s.trim().replace("\"", "")).toList();
    }

    private static MockHttpServletRequestBuilder get(String path) {
        return request(HttpMethod.GET, path);
    }

    private static MockHttpServletRequestBuilder post(String path, String json) {
        return request(HttpMethod.POST, path).contentType(MediaType.APPLICATION_JSON).content(json);
    }

    private static MockHttpServletRequestBuilder put(String path, String json) {
        return request(HttpMethod.PUT, path).contentType(MediaType.APPLICATION_JSON).content(json);
    }

}
