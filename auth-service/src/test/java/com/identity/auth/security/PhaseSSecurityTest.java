package com.identity.auth.security;

import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

/**
 * Phase S security regression suite for the auth service (see the Phase S test list, T-S-*).
 * Runs against an in-memory database and a throwaway key; it is a required CI gate for the hotfix.
 */
@SpringBootTest
@ActiveProfiles("test")
@ExtendWith(OutputCaptureExtension.class)
class PhaseSSecurityTest {

    static final String ISSUER = "https://auth.company.com";
    /** Phase 1: the admin endpoints accept only auth-api tokens. */
    static final String AUDIENCE = "auth-api";
    static final String ORIGIN = "http://localhost:3000";
    static final String PLATFORM = "platform-tenant";
    static final String TENANT_A = "tenant-a";
    static final String TENANT_B = "tenant-b";
    static final String PASSWORD = "Passw0rd!";

    @Autowired WebApplicationContext context;
    @Autowired RsaKeyProvider keys;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired PasswordEncoder passwordEncoder;

    MockMvc mvc;
    /** Username to user id: tokens carry the id as subject (Phase 1). */
    final Map<String, String> ids = new HashMap<>();
    String userBId;
    String roleBId;
    String teacherAId;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();

        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
        tenants.deleteAll();

        tenants.save(new TenantEntity(PLATFORM, "Platform", "platform", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "tenant-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "tenant-b", "ACTIVE"));

        RoleEntity platformSysAdmin = role(PLATFORM, "SYSTEM_ADMIN");
        RoleEntity adminA = role(TENANT_A, "ADMIN");
        RoleEntity teacherA = role(TENANT_A, "TEACHER");
        RoleEntity sysAdminInA = role(TENANT_A, "SYSTEM_ADMIN"); // must never count: A is not a platform tenant
        RoleEntity adminB = role(TENANT_B, "ADMIN");
        RoleEntity teacherB = role(TENANT_B, "TEACHER");
        roleBId = teacherB.getId();

        user(PLATFORM, "sysadmin", platformSysAdmin, u -> { });
        user(TENANT_A, "admin-a", adminA, u -> { });
        teacherAId = user(TENANT_A, "teacher-a", teacherA, u -> { }).getId();
        user(TENANT_A, "fake-sysadmin-a", sysAdminInA, u -> { });
        user(TENANT_A, "disabled-admin-a", adminA, u -> u.setEnabled(false));
        user(TENANT_B, "admin-b", adminB, u -> { });
        userBId = user(TENANT_B, "teacher-b", teacherB, u -> { }).getId();
    }

    // ------------------------------------------------------------------ keys (T-S-K*)

    @Test
    void tokenWithCompromisedKeyIdIsRejected_TSK1_TSK4() throws Exception {
        // Valid signature by the current key, but the header names a compromised key id.
        String token = tokenBuilder("admin-a", TENANT_A).header().keyId("test-compromised-kid").and()
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
        assertStatus(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + token), 401);
        assertStatus(get("/api/platform/tenants").header(HttpHeaders.AUTHORIZATION, "Bearer " + token), 401);
    }

    @Test
    void tokenSignedByAnotherKeyIsRejected_TSK1() throws Exception {
        String token = tokenBuilder("admin-a", TENANT_A).signWith(otherKey(), Jwts.SIG.RS256).compact();
        assertStatus(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + token), 401);
    }

    @Test
    void jwksPublishesOnlyTheCurrentKey_TSK3() throws Exception {
        String body = body(get("/.well-known/jwks.json"), 200);
        assertThat(body).contains(keys.getKeyId()).doesNotContain("test-compromised-kid");
    }

    @Test
    void currentKeyTokenIsAccepted_TSK7() throws Exception {
        assertStatus(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A)), 200);
    }

    // ------------------------------------------------------------------ token validation (T-S-V*)

    static Stream<Arguments> invalidTokens() {
        return Stream.of(
                Arguments.of("wrong issuer", "iss"),
                Arguments.of("wrong audience", "aud"),
                Arguments.of("expired", "exp"),
                Arguments.of("not yet valid", "nbf"),
                Arguments.of("no key id", "nokid"),
                Arguments.of("unknown key id", "unknownkid"),
                Arguments.of("RS384 instead of RS256", "rs384"),
                Arguments.of("HS256 signed with the public key", "hs256"),
                Arguments.of("alg none", "none"),
                Arguments.of("no tenant", "notenant"),
                Arguments.of("garbage", "garbage"));
    }

    @ParameterizedTest(name = "T-S-V: {0} -> 401")
    @MethodSource("invalidTokens")
    void invalidTokensAreRejected_TSV1_TSV2(String description, String variant) throws Exception {
        assertStatus(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + invalidToken(variant)), 401);
    }

    // ------------------------------------------------------------------ platform endpoints (T-S-E1..E3)

    static Stream<Arguments> platformEndpoints() {
        return Stream.of(
                Arguments.of(HttpMethod.GET, "/api/platform/tenants", null),
                Arguments.of(HttpMethod.GET, "/api/platform/tenants/" + TENANT_B, null),
                Arguments.of(HttpMethod.POST, "/api/platform/tenants", "{\"name\":\"Evil\",\"slug\":\"evil\"}"),
                Arguments.of(HttpMethod.PUT, "/api/platform/tenants/" + TENANT_B + "/status", "{\"status\":\"INACTIVE\"}"),
                Arguments.of(HttpMethod.PUT, "/api/platform/tenants/" + TENANT_B, "{\"name\":\"Renamed\"}"),
                Arguments.of(HttpMethod.GET, "/api/platform/tenants/" + TENANT_B + "/users", null),
                Arguments.of(HttpMethod.POST, "/api/platform/tenants/" + TENANT_B + "/users",
                        "{\"username\":\"intruder\",\"password\":\"x\",\"roleCode\":\"ADMIN\"}"),
                Arguments.of(HttpMethod.PUT, "/api/platform/tenants/" + TENANT_B + "/users/{userB}/password",
                        "{\"newPassword\":\"owned\"}"),
                Arguments.of(HttpMethod.PUT, "/api/platform/tenants/" + TENANT_B + "/users/{userB}/status",
                        "{\"enabled\":false}"));
    }

    @ParameterizedTest(name = "T-S-E1 anonymous {0} {1} -> 401")
    @MethodSource("platformEndpoints")
    void platformEndpointsRejectAnonymousCallers_TSE1(HttpMethod method, String path, String json) throws Exception {
        String hashBefore = users.findById(userBId).orElseThrow().getPasswordHash();
        assertStatus(call(method, path, json), 401);
        assertPlatformDataUnchanged(hashBefore);
    }

    @ParameterizedTest(name = "T-S-E2 tenant admin {0} {1} -> 403")
    @MethodSource("platformEndpoints")
    void platformEndpointsRejectTenantAdmins_TSE2(HttpMethod method, String path, String json) throws Exception {
        String hashBefore = users.findById(userBId).orElseThrow().getPasswordHash();
        assertStatus(call(method, path, json).header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A)), 403);
        assertPlatformDataUnchanged(hashBefore);
    }

    @Test
    void roleClaimIsNotTrusted_TSE3() throws Exception {
        // A token that *claims* SYSTEM_ADMIN for a user who does not hold it.
        String token = tokenBuilder("teacher-a", TENANT_A).claim("role", "SYSTEM_ADMIN")
                .signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
        assertStatus(get("/api/platform/tenants").header(HttpHeaders.AUTHORIZATION, "Bearer " + token), 403);
    }

    @Test
    void systemAdminRoleOutsideThePlatformTenantIsIgnored_TSE3() throws Exception {
        assertStatus(get("/api/platform/tenants").header(HttpHeaders.AUTHORIZATION, bearer("fake-sysadmin-a", TENANT_A)), 403);
    }

    @Test
    void platformSystemAdminCanManageTenantUsers() throws Exception {
        assertStatus(get("/api/platform/tenants").header(HttpHeaders.AUTHORIZATION, bearer("sysadmin", PLATFORM)), 200);

        assertStatus(put("/api/platform/tenants/" + TENANT_B + "/users/" + userBId + "/status", "{\"enabled\":false}")
                .header(HttpHeaders.AUTHORIZATION, bearer("sysadmin", PLATFORM)), 200);
        assertThat(users.findById(userBId).orElseThrow().isEnabled()).isFalse();

        // The path tenant must be the user's tenant.
        assertStatus(put("/api/platform/tenants/" + TENANT_A + "/users/" + userBId + "/status", "{\"enabled\":true}")
                .header(HttpHeaders.AUTHORIZATION, bearer("sysadmin", PLATFORM)), 403);
        assertThat(users.findById(userBId).orElseThrow().isEnabled()).isFalse();
    }

    // ------------------------------------------------------------------ tenant admin endpoints (T-S-E4..E6)

    static Stream<Arguments> adminEndpoints() {
        return Stream.of(
                Arguments.of(HttpMethod.GET, "/api/admin/users", null),
                Arguments.of(HttpMethod.POST, "/api/admin/users",
                        "{\"username\":\"new-user\",\"password\":\"x\",\"roleCodes\":[\"TEACHER\"]}"),
                Arguments.of(HttpMethod.PUT, "/api/admin/users/{userB}/status", "{\"enabled\":false}"),
                Arguments.of(HttpMethod.PUT, "/api/admin/users/{userB}/password", "{\"newPassword\":\"owned\"}"),
                Arguments.of(HttpMethod.PUT, "/api/admin/users/{userB}", "{\"firstName\":\"x\"}"),
                Arguments.of(HttpMethod.DELETE, "/api/admin/users/{userB}", null),
                Arguments.of(HttpMethod.GET, "/api/admin/roles", null),
                Arguments.of(HttpMethod.POST, "/api/admin/roles", "{\"code\":\"NEWROLE\",\"name\":\"New\"}"),
                Arguments.of(HttpMethod.PUT, "/api/admin/roles/{roleB}", "{\"name\":\"Renamed\"}"),
                Arguments.of(HttpMethod.GET, "/api/admin/permissions", null));
    }

    @ParameterizedTest(name = "T-S-E4 anonymous {0} {1} -> 401")
    @MethodSource("adminEndpoints")
    void adminEndpointsRejectAnonymousCallers_TSE4(HttpMethod method, String path, String json) throws Exception {
        assertStatus(call(method, path, json), 401);
    }

    static Stream<Arguments> adminWriteEndpoints() {
        return adminEndpoints().filter(a -> a.get()[0] != HttpMethod.GET);
    }

    @ParameterizedTest(name = "T-S-E5 non-admin {0} {1} -> 403")
    @MethodSource("adminWriteEndpoints")
    void adminWritesRequireTheAdminRole_TSE5(HttpMethod method, String path, String json) throws Exception {
        assertStatus(call(method, path, json).header(HttpHeaders.AUTHORIZATION, bearer("teacher-a", TENANT_A)), 403);
        assertStatus(call(method, path, json).header(HttpHeaders.AUTHORIZATION, bearer("disabled-admin-a", TENANT_A)), 403);
    }

    @Test
    void tenantMembersReadOnlyTheirOwnTenant_TSE6() throws Exception {
        String body = body(get("/api/admin/users/directory")
                .header(HttpHeaders.AUTHORIZATION, bearer("teacher-a", TENANT_A))
                .header("X-Tenant-ID", TENANT_B)
                .param("tenantId", TENANT_B), 200);
        assertThat(body).contains("admin-a").doesNotContain("admin-b").doesNotContain("teacher-b");

        String roleBody = body(get("/api/admin/roles")
                .header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A))
                .header("X-Tenant-ID", TENANT_B), 200);
        assertThat(roleBody).doesNotContain(roleBId);
    }

    @ParameterizedTest(name = "T-S-E6 tenant A admin + X-Tenant-ID B: {0} {1}")
    @MethodSource("adminWriteEndpoints")
    void tenantHeaderCannotReachAnotherTenant_TSE6(HttpMethod method, String path, String json) throws Exception {
        UserAccountEntity before = users.findById(userBId).orElseThrow();
        MvcResult result = mvc.perform(call(method, path, json)
                .header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A))
                .header("X-Tenant-ID", TENANT_B)
                .param("tenantId", TENANT_B)).andReturn();

        UserAccountEntity after = users.findById(userBId).orElseThrow();
        assertThat(after.isEnabled()).isEqualTo(before.isEnabled());
        assertThat(after.isDeleted()).isEqualTo(before.isDeleted());
        assertThat(after.getPasswordHash()).isEqualTo(before.getPasswordHash());
        assertThat(after.getFirstName()).isEqualTo(before.getFirstName());
        assertThat(roles.findById(roleBId).orElseThrow().getName()).isEqualTo("TEACHER");
        // Anything created lands in tenant A, never in B.
        assertThat(users.findByTenantIdAndIsDeletedFalse(TENANT_B)).hasSize(2);
        assertThat(roles.findByTenantIdAndIsDeletedFalse(TENANT_B)).hasSize(2);
        if (path.contains("{userB}") || path.contains("{roleB}")) {
            assertThat(result.getResponse().getStatus()).isIn(403, 404);
        }
    }

    @Test
    void tenantAdminCannotCreateOrAssignPlatformRoles() throws Exception {
        String admin = bearer("admin-a", TENANT_A);
        assertStatus(post("/api/admin/users",
                "{\"username\":\"escalated\",\"password\":\"x\",\"roleCodes\":[\"SYSTEM_ADMIN\"]}")
                .header(HttpHeaders.AUTHORIZATION, admin), 403);
        assertThat(users.findByTenantIdAndUsername(TENANT_A, "escalated")).isEmpty();

        assertStatus(put("/api/admin/users/" + teacherAId, "{\"roleCodes\":[\"system_admin\"]}")
                .header(HttpHeaders.AUTHORIZATION, admin), 403);
        assertThat(users.findById(teacherAId).orElseThrow().getRoles())
                .noneMatch(r -> r.getCode().equalsIgnoreCase("SYSTEM_ADMIN"));

        assertStatus(post("/api/admin/roles", "{\"code\":\"SYSTEM_ADMIN\",\"name\":\"x\"}")
                .header(HttpHeaders.AUTHORIZATION, admin), 403);
    }

    // ------------------------------------------------------------------ removed / closed endpoints (T-S-E7, E8)

    @Test
    void registrationIsDisabled_TSE7() throws Exception {
        String json = "{\"username\":\"selfreg\",\"password\":\"x\",\"email\":\"selfreg@example.com\"}";
        // Phase 1: no chain matches /api/auth/register any more, so the default chain denies it.
        assertStatus(post("/api/auth/register", json).header("X-Tenant-ID", TENANT_A), 403);
        assertStatus(post("/api/auth/register", json).header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A)), 403);
        assertThat(users.findByTenantIdAndUsername(TENANT_A, "selfreg")).isEmpty();
    }

    @Test
    void h2ConsoleAndApiDocsAreClosed_TSE8() throws Exception {
        for (String path : new String[]{"/h2-console", "/h2-console/login.do", "/v3/api-docs", "/swagger-ui.html"}) {
            assertThat(status(get(path))).as(path).isIn(401, 403, 404);
            assertThat(status(get(path).header(HttpHeaders.AUTHORIZATION, bearer("admin-a", TENANT_A))))
                    .as(path).isIn(403, 404);
        }
    }

    // ------------------------------------------------------------------ token issuance stays reachable (T-S-I*)

    @Test
    void loginAndPublicEndpointsNeedNoAccessToken_TSI1_TSI2() throws Exception {
        for (String header : new String[]{null, "Bearer garbage", "Bearer " + invalidToken("exp")}) {
            String login = body(withHeader(post("/api/auth/login",
                    "{\"tenantId\":\"" + TENANT_A + "\",\"username\":\"admin-a\",\"password\":\"" + PASSWORD + "\"}"),
                    header), 200);
            assertThat(login).contains("accessToken");

            body(withHeader(get("/.well-known/jwks.json"), header), 200);
            body(withHeader(get("/.well-known/openid-configuration"), header), 200);
            body(withHeader(get("/api/tenants"), header), 200);
            assertThat(status(withHeader(post("/api/auth/logout", "{}").header(HttpHeaders.ORIGIN, ORIGIN), header)))
                    .isNotIn(401, 403);

            // No refresh cookie: a business error, not the access-token entry point.
            MvcResult refresh = mvc.perform(withHeader(post("/api/auth/refresh", "{}").header(HttpHeaders.ORIGIN, ORIGIN),
                    header)).andReturn();
            assertThat(refresh.getResponse().getContentAsString()).doesNotContain("Authentication required");
        }
    }

    // ------------------------------------------------------------------ CORS and logging (T-S-C*, T-S-R2)

    @Test
    void corsAllowsOnlyConfiguredOrigins_TSC1_TSC2() throws Exception {
        MvcResult denied = mvc.perform(request(HttpMethod.OPTIONS, "/api/auth/login")
                .header(HttpHeaders.ORIGIN, "https://evil.example")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")).andReturn();
        assertThat(denied.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)).isNull();

        MvcResult allowed = mvc.perform(request(HttpMethod.OPTIONS, "/api/auth/login")
                .header(HttpHeaders.ORIGIN, "http://localhost:3000")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")).andReturn();
        assertThat(allowed.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)).isEqualTo("http://localhost:3000");
    }

    @Test
    void rejectedTokensAreNotLogged_TSR2(CapturedOutput output) throws Exception {
        String forged = tokenBuilder("admin-a", TENANT_A).signWith(otherKey(), Jwts.SIG.RS256).compact();
        assertStatus(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + forged), 401);
        assertThat(output.getAll()).doesNotContain(forged).doesNotContain(forged.substring(0, 40));
    }

    // ------------------------------------------------------------------ helpers

    private RoleEntity role(String tenantId, String code) {
        return roles.save(new RoleEntity(UUID.randomUUID().toString(), tenantId, code, code));
    }

    private UserAccountEntity user(String tenantId, String username, RoleEntity role, Consumer<UserAccountEntity> tweak) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@example.com", passwordEncoder.encode(PASSWORD));
        u.getRoles().add(role);
        tweak.accept(u);
        UserAccountEntity saved = users.save(u);
        ids.put(username, saved.getId());
        return saved;
    }

    private void assertPlatformDataUnchanged(String userBPasswordHashBefore) {
        assertThat(tenants.count()).isEqualTo(3);
        assertThat(tenants.findById(TENANT_B).orElseThrow().getName()).isEqualTo("Tenant B");
        assertThat(users.findByTenantIdAndUsername(TENANT_B, "intruder")).isEmpty();
        UserAccountEntity userB = users.findById(userBId).orElseThrow();
        assertThat(userB.getPasswordHash()).isEqualTo(userBPasswordHashBefore);
        assertThat(userB.isEnabled()).isTrue();
    }

    private JwtBuilder tokenBuilder(String subject, String tenantId) {
        return tokenBuilder(subject, tenantId, AUDIENCE);
    }

    /** A well-formed user access token for {@code username}: subject = its user id, typ at+jwt, a session id. */
    private JwtBuilder tokenBuilder(String username, String tenantId, String audience) {
        Instant now = Instant.now();
        JwtBuilder builder = Jwts.builder()
                .header().keyId(keys.getKeyId()).type("at+jwt").and()
                .issuer(ISSUER)
                .subject(ids.getOrDefault(username, username))
                .audience().add(audience).and()
                .claim("sid", UUID.randomUUID().toString())
                .claim("preferred_username", username)
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(300)));
        if (tenantId != null) {
            builder.claim("tenant_id", tenantId);
        }
        return builder;
    }

    private String bearer(String subject, String tenantId) {
        return "Bearer " + tokenBuilder(subject, tenantId).signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    private String invalidToken(String variant) {
        PrivateKey key = keys.getPrivateKey();
        Instant now = Instant.now();
        return switch (variant) {
            case "iss" -> tokenBuilder("admin-a", TENANT_A).issuer("https://evil.example").signWith(key, Jwts.SIG.RS256).compact();
            case "aud" -> tokenBuilder("admin-a", TENANT_A, "other-api").signWith(key, Jwts.SIG.RS256).compact();
            case "exp" -> tokenBuilder("admin-a", TENANT_A).issuedAt(Date.from(now.minusSeconds(600)))
                    .expiration(Date.from(now.minusSeconds(120))).signWith(key, Jwts.SIG.RS256).compact();
            case "nbf" -> tokenBuilder("admin-a", TENANT_A).notBefore(Date.from(now.plusSeconds(300)))
                    .signWith(key, Jwts.SIG.RS256).compact();
            case "nokid" -> Jwts.builder().header().type("at+jwt").and()
                    .issuer(ISSUER).subject(ids.get("admin-a")).audience().add(AUDIENCE).and()
                    .claim("tenant_id", TENANT_A).claim("sid", "s").expiration(Date.from(now.plusSeconds(300)))
                    .signWith(key, Jwts.SIG.RS256).compact();
            case "unknownkid" -> tokenBuilder("admin-a", TENANT_A).header().keyId("some-other-kid").and()
                    .signWith(key, Jwts.SIG.RS256).compact();
            case "rs384" -> tokenBuilder("admin-a", TENANT_A).signWith(key, Jwts.SIG.RS384).compact();
            case "hs256" -> tokenBuilder("admin-a", TENANT_A)
                    .signWith(Keys.hmacShaKeyFor(keys.getPublicKey().getEncoded()), Jwts.SIG.HS256).compact();
            case "none" -> unsignedToken();
            case "notenant" -> tokenBuilder("admin-a", null).signWith(key, Jwts.SIG.RS256).compact();
            case "garbage" -> "not-a-jwt";
            default -> throw new IllegalArgumentException(variant);
        };
    }

    private String unsignedToken() {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        long exp = Instant.now().plusSeconds(300).getEpochSecond();
        String header = "{\"alg\":\"none\",\"typ\":\"at+jwt\",\"kid\":\"" + keys.getKeyId() + "\"}";
        String payload = "{\"iss\":\"" + ISSUER + "\",\"aud\":\"" + AUDIENCE + "\",\"sub\":\"" + ids.get("admin-a")
                + "\",\"tenant_id\":\"" + TENANT_A + "\",\"sid\":\"s\",\"exp\":" + exp + "}";
        return b64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".";
    }

    private static PrivateKey otherKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        return pair.getPrivate();
    }

    private MockHttpServletRequestBuilder call(HttpMethod method, String path, String json) {
        String resolved = path.replace("{userB}", userBId).replace("{roleB}", roleBId);
        MockHttpServletRequestBuilder builder = request(method, resolved);
        if (json != null) {
            builder.contentType(MediaType.APPLICATION_JSON).content(json);
        }
        return builder;
    }

    private MockHttpServletRequestBuilder get(String path) {
        return request(HttpMethod.GET, path);
    }

    private MockHttpServletRequestBuilder post(String path, String json) {
        return call(HttpMethod.POST, path, json);
    }

    private MockHttpServletRequestBuilder put(String path, String json) {
        return call(HttpMethod.PUT, path, json);
    }

    private static MockHttpServletRequestBuilder withHeader(MockHttpServletRequestBuilder builder, String authorization) {
        return authorization == null ? builder : builder.header(HttpHeaders.AUTHORIZATION, authorization);
    }

    private int status(MockHttpServletRequestBuilder builder) throws Exception {
        return mvc.perform(builder).andReturn().getResponse().getStatus();
    }

    private void assertStatus(MockHttpServletRequestBuilder builder, int expected) throws Exception {
        MvcResult result = mvc.perform(builder).andReturn();
        assertThat(result.getResponse().getStatus())
                .as(result.getRequest().getMethod() + " " + result.getRequest().getRequestURI()
                        + " -> " + result.getResponse().getContentAsString())
                .isEqualTo(expected);
    }

    private String body(MockHttpServletRequestBuilder builder, int expected) throws Exception {
        MvcResult result = mvc.perform(builder).andReturn();
        String content = result.getResponse().getContentAsString();
        assertThat(result.getResponse().getStatus()).as(content).isEqualTo(expected);
        return content;
    }
}
