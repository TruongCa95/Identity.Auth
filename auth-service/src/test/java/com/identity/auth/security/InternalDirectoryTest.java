package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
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

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.identity.auth.infrastructure.persistence.entity.OrgUnitEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.ServiceClientEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataOrgUnitRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserUnitRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataServiceClientRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.CatalogSynchronizer;

import jakarta.servlet.Filter;

/**
 * The internal user directory the business API reads instead of the Auth tables: service tokens with directory.read
 * only, always one tenant, and "who holds a permission" exactly as the authorization context computes it.
 */
@SpringBootTest
@ActiveProfiles("test")
class InternalDirectoryTest {

    static final String TENANT_A = "dir-tenant-a";
    static final String TENANT_B = "dir-tenant-b";
    static final String INACTIVE = "dir-tenant-off";
    static final String SECRET = "dir-client-secret";
    static final ObjectMapper JSON = new ObjectMapper();

    @Autowired WebApplicationContext context;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataPermissionRepository permissions;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired SpringDataPasswordResetTokenRepository resetTokens;
    @Autowired SpringDataServiceClientRepository serviceClients;
    @Autowired SpringDataOrgUnitRepository orgUnits;
    @Autowired SpringDataUserUnitRoleRepository unitRoles;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired CatalogSynchronizer synchronizer;
    @Autowired AuthorizationContextService contexts;
    @Autowired JdbcTemplate jdbc;

    MockMvc mvc;
    String token;
    String teacher;      // TEACHER: TIMESHEET.ACCESS + TIMESHEET.SUBMIT
    String noAccess;     // TIMESHEET.SUBMIT without the module access: does not hold it
    String admin;        // ADMIN system role, no explicit grants
    String disabled;     // TEACHER but disabled
    String locked;       // TEACHER but locked
    String foreigner;    // tenant B, TEACHER
    String offTeacher;   // inactive tenant, TEACHER

    @BeforeEach
    void setUp() throws Exception {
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
        serviceClients.deleteAll();
        jdbc.update("DELETE FROM AuthorizationPolicyVersions");
        synchronizer.sync();

        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "dir-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "dir-b", "ACTIVE"));
        tenants.save(new TenantEntity(INACTIVE, "Off", "dir-off", "INACTIVE"));

        RoleEntity teacherRole = role(TENANT_A, "TEACHER", "Giáo viên", "TIMESHEET.ACCESS", "TIMESHEET.SUBMIT");
        RoleEntity halfRole = role(TENANT_A, "HALF", "Thiếu quyền vào module", "TIMESHEET.SUBMIT");
        RoleEntity adminRole = role(TENANT_A, "ADMIN", "Quản trị");
        RoleEntity foreignRole = role(TENANT_B, "TEACHER", "Giáo viên B", "TIMESHEET.ACCESS", "TIMESHEET.SUBMIT");
        RoleEntity offRole = role(INACTIVE, "TEACHER", "Giáo viên off", "TIMESHEET.ACCESS", "TIMESHEET.SUBMIT");

        teacher = user(TENANT_A, "an", true, false, teacherRole);
        noAccess = user(TENANT_A, "binh", true, false, halfRole);
        admin = user(TENANT_A, "chi", true, false, adminRole);
        disabled = user(TENANT_A, "dung", false, false, teacherRole);
        locked = user(TENANT_A, "giang", true, true, teacherRole);
        foreigner = user(TENANT_B, "hoa", true, false, foreignRole);
        offTeacher = user(INACTIVE, "khanh", true, false, offRole);

        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "core-platform",
                passwordEncoder.encode(SECRET), "authz.context.read authz.version.read directory.read", "business API"));
        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "authz-only",
                passwordEncoder.encode(SECRET), "authz.context.read authz.version.read", "no directory scope"));
        token = serviceToken("core-platform", "directory.read");
    }

    // ------------------------------------------------------------------ access

    @Test
    void onlyServiceTokensWithTheDirectoryScopeGetIn() throws Exception {
        String path = "/internal/directory/tenants/" + TENANT_A + "/users";
        expect(get(path), 401);
        expect(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken("authz-only", "authz.context.read")), 403);
        expect(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token), 200);
    }

    @Test
    void responsesAreNeverCachedAndCarryNoCredentials() throws Exception {
        MvcResult result = expect(call(get("/internal/directory/tenants/" + TENANT_A + "/users")), 200);
        assertThat(result.getResponse().getHeader(HttpHeaders.CACHE_CONTROL)).contains("no-store");
        assertThat(body(result)).doesNotContain("passwordHash").doesNotContain("PasswordHash").doesNotContain("$2a$");
    }

    // ------------------------------------------------------------------ users

    @Test
    void listsTheEnabledUsersOfOneTenantOnly() throws Exception {
        assertThat(usernames(call(get("/internal/directory/tenants/" + TENANT_A + "/users"))))
                .containsExactly("an", "binh", "chi", "giang");
    }

    @Test
    void lookupIgnoresDisabledUsersAndOtherTenants() throws Exception {
        String ids = JSON.writeValueAsString(Map.of("ids", List.of(teacher, disabled, foreigner)));
        assertThat(usernames(call(post("/internal/directory/tenants/" + TENANT_A + "/users/lookup", ids))))
                .containsExactly("an");
    }

    @Test
    void oneUserIsFoundAlsoWhenDisabledButNeverInAnotherTenant() throws Exception {
        Map<String, Object> dung = JSON.readValue(body(expect(call(get("/internal/directory/tenants/" + TENANT_A + "/users/" + disabled)), 200)),
                new TypeReference<>() { });
        assertThat(dung).containsEntry("username", "dung").containsEntry("email", "dung@" + TENANT_A + ".example");

        expect(call(get("/internal/directory/tenants/" + TENANT_A + "/users/" + foreigner)), 404);
        expect(call(get("/internal/directory/tenants/" + TENANT_A + "/users/" + UUID.randomUUID())), 404);
    }

    @Test
    void listsHoldersOfARole() throws Exception {
        assertThat(usernames(call(get("/internal/directory/tenants/" + TENANT_A + "/users?roles=TEACHER,ADMIN"))))
                .containsExactly("an", "chi", "giang");
    }

    @Test
    void rolesWithoutAUnitKeepTodaysResult() throws Exception {
        // Regression pin (Approval Management V1): disabled users are out, locked ones are still listed, ordered by username.
        assertThat(usernames(call(get("/internal/directory/tenants/" + TENANT_A + "/users?roles=TEACHER"))))
                .containsExactly("an", "giang");
        assertThat(usernames(call(get("/internal/directory/tenants/" + TENANT_A + "/users?roles=TEACHER,HALF,ADMIN"))))
                .containsExactly("an", "binh", "chi", "giang");
        assertThat(usernames(call(get("/internal/directory/tenants/" + TENANT_A + "/users?roles=NOPE")))).isEmpty();
    }

    @Test
    void rolesWithAUnitNeedAUnitOfTheTenant() throws Exception {
        String base = "/internal/directory/tenants/";
        OrgUnitEntity own = orgUnits.save(new OrgUnitEntity(UUID.randomUUID().toString(), TENANT_A, "U1", "U1 unit"));
        OrgUnitEntity other = orgUnits.save(new OrgUnitEntity(UUID.randomUUID().toString(), TENANT_B, "U2", "U2 unit"));

        // A unit of the tenant: the tenant-wide holders, unlocked ones only.
        assertThat(usernames(call(get(base + TENANT_A + "/users?roles=TEACHER&orgUnitId=" + own.getId())))).containsExactly("an");
        expect(call(get(base + TENANT_A + "/users?roles=TEACHER&orgUnitId=" + other.getId())), 404);
        expect(call(get(base + TENANT_A + "/users?roles=TEACHER&orgUnitId=" + UUID.randomUUID())), 404);
        expect(call(get(base + TENANT_A + "/users?roles=TEACHER&orgUnitId=bad id")), 400);
        // orgUnitId alone is still refused.
        expect(call(get(base + TENANT_A + "/users?orgUnitId=" + own.getId())), 400);
    }

    // ------------------------------------------------------------------ permission holders

    @Test
    void permissionHoldersFollowTheAuthorizationContextRules() throws Exception {
        String path = "/internal/directory/tenants/" + TENANT_A + "/users?permission=TIMESHEET.SUBMIT";

        // binh lacks the module access; dung is disabled; giang is locked; chi only holds it as ADMIN.
        assertThat(usernames(call(get(path)))).containsExactly("an");
        assertThat(usernames(call(get(path + "&includeAdministrators=true")))).containsExactly("an", "chi");

        // The same answer as each user's authorization context (one definition of "holds a permission").
        for (String user : List.of(teacher, noAccess, admin, disabled, locked)) {
            List<String> perms = contexts.contextFor(user, TENANT_A).permissions();
            boolean holds = perms.contains("TIMESHEET.SUBMIT") && perms.contains("TIMESHEET.ACCESS");
            assertThat(contexts.holdersOf(TENANT_A, "TIMESHEET.SUBMIT", true).contains(user)).as(user).isEqualTo(holds);
        }
    }

    @Test
    void anInactiveTenantHasNoPermissionHolders() throws Exception {
        assertThat(usernames(call(get("/internal/directory/tenants/" + INACTIVE + "/users?permission=TIMESHEET.SUBMIT"))))
                .isEmpty();
    }

    @Test
    void rolesOfTheTenant() throws Exception {
        List<Map<String, Object>> list = JSON.readValue(body(expect(call(get("/internal/directory/tenants/" + TENANT_A + "/roles")), 200)),
                new TypeReference<>() { });
        assertThat(list).extracting(r -> r.get("code")).containsExactlyInAnyOrder("TEACHER", "HALF", "ADMIN");
    }

    // ------------------------------------------------------------------ input checks

    @Test
    void refusesMalformedInput() throws Exception {
        String base = "/internal/directory/tenants/";
        expect(call(get(base + "x".repeat(40) + "/users")), 400);
        expect(call(get(base + TENANT_A + "/users?permission=bad code")), 400);
        expect(call(get(base + TENANT_A + "/users?permission=TIMESHEET.SUBMIT&roles=TEACHER")), 400);
        String tooManyRoles = String.join(",", java.util.stream.IntStream.range(0, 60).mapToObj(i -> "R" + i).toList());
        expect(call(get(base + TENANT_A + "/users?roles=" + tooManyRoles)), 400);
        expect(call(post(base + TENANT_A + "/users/lookup", "{\"ids\":[\"' OR 1=1 --\"]}")), 400);
    }

    // ------------------------------------------------------------------ helpers

    private RoleEntity role(String tenantId, String code, String name, String... grants) {
        RoleEntity role = new RoleEntity(UUID.randomUUID().toString(), tenantId, code, name);
        role.setSystem("ADMIN".equals(code));
        for (String grant : grants) {
            role.getPermissions().add(permissions.findAll().stream().filter(p -> p.getCode().equals(grant)).findFirst().orElseThrow());
        }
        return roles.save(role);
    }

    private String user(String tenantId, String username, boolean enabled, boolean isLocked, RoleEntity... userRoles) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@" + tenantId + ".example", passwordEncoder.encode("Pw-" + username + "-1!"));
        for (RoleEntity r : userRoles) u.getRoles().add(r);
        u.setEnabled(enabled);
        u.setLocked(isLocked);
        return users.save(u).getId();
    }

    private String serviceToken(String clientId, String scope) throws Exception {
        String basic = "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
        MvcResult result = expect(request(HttpMethod.POST, "/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .content("grant_type=client_credentials&scope=" + scope.replace(" ", "+"))
                .header(HttpHeaders.AUTHORIZATION, basic), 200);
        return (String) JSON.readValue(body(result), new TypeReference<Map<String, Object>>() { }).get("access_token");
    }

    private MockHttpServletRequestBuilder call(MockHttpServletRequestBuilder builder) {
        return builder.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
    }

    private List<String> usernames(MockHttpServletRequestBuilder call) throws Exception {
        List<Map<String, Object>> list = JSON.readValue(body(expect(call, 200)), new TypeReference<>() { });
        return list.stream().map(u -> (String) u.get("username")).toList();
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
        return result.getResponse().getContentAsString(StandardCharsets.UTF_8);
    }

    private static MockHttpServletRequestBuilder get(String path) {
        return request(HttpMethod.GET, path);
    }

    private static MockHttpServletRequestBuilder post(String path, String json) {
        return request(HttpMethod.POST, path).contentType(MediaType.APPLICATION_JSON).content(json);
    }
}
