package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.identity.auth.domain.model.OpaqueToken;
import com.identity.auth.infrastructure.persistence.entity.PasswordResetTokenEntity;
import com.identity.auth.infrastructure.persistence.entity.RefreshTokenEntity;
import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.ServiceClientEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataServiceClientRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;

/**
 * Phase 1 regression suite: tenant-scoped login, user id as subject, refresh-token sessions, one audience per
 * token, service tokens, the security chains, Origin checks on cookie endpoints, rate limits and password reset.
 */
@SpringBootTest
@ActiveProfiles("test")
class PhaseOneIdentityTest {

    static final String ISSUER = "https://auth.company.com";
    static final String ORIGIN = "http://localhost:3000";
    static final String TENANT_A = "tenant-a";
    static final String TENANT_B = "tenant-b";
    static final String INACTIVE = "tenant-inactive";
    static final String PASSWORD_A = "Alice-in-A-1!";
    static final String PASSWORD_B = "Alice-in-B-2!";
    static final String CLIENT_SECRET = "core-platform-test-secret";

    @Autowired WebApplicationContext context;
    @Autowired RsaKeyProvider keys;
    @Autowired SpringDataTenantRepository tenants;
    @Autowired SpringDataRoleRepository roles;
    @Autowired SpringDataUserCredentialRepository users;
    @Autowired SpringDataRefreshTokenRepository refreshTokens;
    @Autowired SpringDataPasswordResetTokenRepository resetTokens;
    @Autowired SpringDataServiceClientRepository serviceClients;
    @Autowired PasswordEncoder passwordEncoder;

    MockMvc mvc;
    final Map<String, String> ids = new HashMap<>();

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

        tenants.save(new TenantEntity(TENANT_A, "Tenant A", "tenant-a", "ACTIVE"));
        tenants.save(new TenantEntity(TENANT_B, "Tenant B", "tenant-b", "ACTIVE"));
        tenants.save(new TenantEntity(INACTIVE, "Inactive", "inactive", "INACTIVE"));

        RoleEntity adminA = roles.save(new RoleEntity(UUID.randomUUID().toString(), TENANT_A, "ADMIN", "ADMIN"));
        RoleEntity adminB = roles.save(new RoleEntity(UUID.randomUUID().toString(), TENANT_B, "ADMIN", "ADMIN"));
        RoleEntity adminInactive = roles.save(new RoleEntity(UUID.randomUUID().toString(), INACTIVE, "ADMIN", "ADMIN"));

        // The same username in two tenants: two different accounts (D4).
        user("alice@A", TENANT_A, "alice", PASSWORD_A, adminA, true);
        user("alice@B", TENANT_B, "alice", PASSWORD_B, adminB, true);
        user("bob@A", TENANT_A, "bob", PASSWORD_A, adminA, true);
        user("carol@A", TENANT_A, "carol", PASSWORD_A, adminA, true);
        user("dave@A", TENANT_A, "dave", PASSWORD_A, adminA, false);
        user("eve@Inactive", INACTIVE, "eve", PASSWORD_A, adminInactive, true);
        user("frank@A", TENANT_A, "frank", PASSWORD_A, adminA, true);

        serviceClients.save(new ServiceClientEntity(UUID.randomUUID().toString(), "core-platform",
                passwordEncoder.encode(CLIENT_SECRET), "authz.context.read directory.read", "test client"));
        ServiceClientEntity retired = new ServiceClientEntity(UUID.randomUUID().toString(), "retired-service",
                passwordEncoder.encode(CLIENT_SECRET), "authz.context.read", "disabled");
        retired.setEnabled(false);
        serviceClients.save(retired);
    }

    // ------------------------------------------------------------------ tenant-scoped login (D4)

    @Test
    void sameUsernameInTwoTenantsAreTwoAccounts() throws Exception {
        Claims a = claims(accessToken(login(TENANT_A, "alice", PASSWORD_A, null, 200)));
        Claims b = claims(accessToken(login(TENANT_B, "alice", PASSWORD_B, null, 200)));

        assertThat(a.getSubject()).isEqualTo(ids.get("alice@A"));
        assertThat(b.getSubject()).isEqualTo(ids.get("alice@B"));
        assertThat(a.get("tenant_id", String.class)).isEqualTo(TENANT_A);
        assertThat(b.get("tenant_id", String.class)).isEqualTo(TENANT_B);

        // Each account accepts only its own password.
        login(TENANT_B, "alice", PASSWORD_A, null, 401);
        login(TENANT_A, "alice", PASSWORD_B, null, 401);
    }

    @Test
    void loginFailsTheSameWayForEveryReason() throws Exception {
        String wrongTenant = body(login(TENANT_B, "bob", PASSWORD_A, null, 401));
        String unknownTenant = body(login("no-such-tenant", "bob", PASSWORD_A, null, 401));
        String noTenant = body(login(null, "bob", PASSWORD_A, null, 401));
        String disabledUser = body(login(TENANT_A, "dave", PASSWORD_A, null, 401));
        String inactiveTenant = body(login(INACTIVE, "eve", PASSWORD_A, null, 401));
        for (String other : new String[]{unknownTenant, noTenant, disabledUser, inactiveTenant}) {
            assertThat(message(other)).isEqualTo(message(wrongTenant));
        }
    }

    @Test
    void accessTokenHasTheRfc9068ShapeWithTheUserIdAsSubject() throws Exception {
        MvcResult result = login(TENANT_A, "bob", PASSWORD_A, null, 200);
        Jws<Claims> jws = parse(accessToken(result));
        Claims c = jws.getPayload();

        assertThat(jws.getHeader().getType()).isEqualTo("at+jwt");
        assertThat(jws.getHeader().getAlgorithm()).isEqualTo("RS256");
        assertThat(c.getAudience()).containsExactly("core-platform-api");
        assertThat(c.getSubject()).isEqualTo(ids.get("bob@A"));
        assertThat(c.get("preferred_username", String.class)).isEqualTo("bob");
        assertThat(c.get("sid", String.class)).isNotBlank();
        // D9: no role or permission travels in a token; every decision reads the permission matrix.
        assertThat(c).doesNotContainKeys("role", "roles", "permissions");
        assertThat(c.getId()).isNotBlank();
        assertThat(c.getNotBefore()).isNotNull();
        assertThat(c.getExpiration().getTime() - c.getIssuedAt().getTime()).isEqualTo(900_000);
        assertThat(body(result)).contains("\"expiresIn\":900").contains("\"audience\":\"core-platform-api\"");
    }

    // ------------------------------------------------------------------ refresh sessions (D10)

    @Test
    void refreshTokenIsStoredOnlyAsItsHash() throws Exception {
        String secret = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200)).getValue();
        assertThat(refreshTokens.findAll()).hasSize(1).allSatisfy(t -> {
            assertThat(t.getTokenHash()).isEqualTo(OpaqueToken.hash(secret)).isNotEqualTo(secret);
            assertThat(t.getId()).isNotEqualTo(secret);
        });
    }

    @Test
    void refreshRotatesAndReuseRevokesTheWholeSession() throws Exception {
        Cookie first = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        MvcResult rotated = refresh(first, null, 200);
        Cookie second = refreshCookie(rotated);
        assertThat(second.getValue()).isNotEqualTo(first.getValue());
        assertThat(claims(accessToken(rotated)).getSubject()).isEqualTo(ids.get("bob@A"));

        // The old token is presented again: theft is assumed, so the newer one dies too.
        refresh(first, null, 401);
        refresh(second, null, 401);
        assertThat(refreshTokens.findAll()).allMatch(RefreshTokenEntity::isRevoked);
    }

    @Test
    void refreshStopsWorkingOnceTheUserIsDisabled() throws Exception {
        Cookie cookie = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        UserAccountEntity bob = users.findById(ids.get("bob@A")).orElseThrow();
        bob.setEnabled(false);
        users.save(bob);

        refresh(cookie, null, 401);
        assertThat(refreshTokens.findAll()).allMatch(RefreshTokenEntity::isRevoked);
    }

    @Test
    void refreshStopsWorkingOnceTheTenantIsDeactivated() throws Exception {
        Cookie cookie = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        TenantEntity tenant = tenants.findById(TENANT_A).orElseThrow();
        tenant.setStatus("INACTIVE");
        tenants.save(tenant);

        refresh(cookie, null, 401);
    }

    @Test
    void logoutEndsTheSession() throws Exception {
        Cookie cookie = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        MvcResult logout = expect(post("/api/auth/logout", null).cookie(cookie).header(HttpHeaders.ORIGIN, ORIGIN), 200);
        assertThat(logout.getResponse().getCookie("refreshToken").getMaxAge()).isZero();

        refresh(cookie, null, 401);
    }

    // ------------------------------------------------------------------ Origin check on cookie endpoints

    @Test
    void refreshAndLogoutNeedAnAllowedOrigin() throws Exception {
        Cookie cookie = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        for (String origin : new String[]{null, "https://evil.example", "null", "http://localhost:3000.evil.example"}) {
            for (String path : new String[]{"/api/auth/refresh", "/api/auth/logout"}) {
                MockHttpServletRequestBuilder call = post(path, null).cookie(cookie);
                if (origin != null) {
                    call.header(HttpHeaders.ORIGIN, origin);
                }
                assertThat(status(call)).as(path + " from " + origin).isEqualTo(403);
            }
        }
        // Nothing was revoked or rotated by the refused calls.
        refresh(cookie, null, 200);
    }

    // ------------------------------------------------------------------ audiences (D5)

    @Test
    void adminEndpointsAcceptOnlyAuthApiTokens() throws Exception {
        MvcResult login = login(TENANT_A, "bob", PASSWORD_A, null, 200);
        assertThat(status(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken(login))))
                .isEqualTo(401);

        MvcResult admin = refresh(refreshCookie(login), "auth-api", 200);
        Claims adminClaims = claims(accessToken(admin));
        assertThat(adminClaims.getAudience()).containsExactly("auth-api");
        assertThat(adminClaims.getExpiration().getTime() - adminClaims.getIssuedAt().getTime()).isEqualTo(300_000);
        assertThat(status(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken(admin))))
                .isEqualTo(200);
    }

    @Test
    void onlyUserAudiencesCanBeRequested() throws Exception {
        login(TENANT_A, "bob", PASSWORD_A, "auth-internal-api", 400);
        login(TENANT_A, "bob", PASSWORD_A, "https://evil.example", 400);
        Cookie cookie = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, "auth-api", 200));
        refresh(cookie, "auth-internal-api", 400);
        // A refused audience does not consume the refresh token.
        refresh(cookie, null, 200);
    }

    @Test
    void changePasswordUsesTheUserIdAndNeedsAnAuthApiToken() throws Exception {
        MvcResult login = login(TENANT_A, "carol", PASSWORD_A, null, 200);
        String json = "{\"currentPassword\":\"" + PASSWORD_A + "\",\"newPassword\":\"Kx-new-pass-3!\"}";
        expect(post("/api/auth/change-password", json).header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken(login)), 401);

        String adminToken = accessToken(refresh(refreshCookie(login), "auth-api", 200));
        expect(post("/api/auth/change-password", json).header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken), 200);
        login(TENANT_A, "carol", "Kx-new-pass-3!", null, 200);
    }

    @Test
    void changingThePasswordEndsEveryOtherSessionButKeepsThisOne() throws Exception {
        Cookie otherDevice = refreshCookie(login(TENANT_A, "carol", PASSWORD_A, null, 200));
        MvcResult thisDevice = refresh(refreshCookie(login(TENANT_A, "carol", PASSWORD_A, null, 200)), "auth-api", 200);
        String bearer = "Bearer " + accessToken(thisDevice);

        // The password policy applies to the user's own change too.
        expect(post("/api/auth/change-password", "{\"currentPassword\":\"" + PASSWORD_A + "\",\"newPassword\":\"short1\"}")
                .header(HttpHeaders.AUTHORIZATION, bearer), 400);
        expect(post("/api/auth/change-password", "{\"currentPassword\":\"" + PASSWORD_A + "\",\"newPassword\":\"Kx-other-pass-5!\"}")
                .header(HttpHeaders.AUTHORIZATION, bearer), 200);

        refresh(refreshCookie(thisDevice), null, 200);   // the session that made the change goes on
        refresh(otherDevice, null, 401);                  // a stolen or forgotten session is signed out
    }

    // ------------------------------------------------------------------ token checks on the user chain

    @Test
    void userChainRejectsTokensOfTheWrongShape() throws Exception {
        String id = ids.get("bob@A");
        Map<String, JwtBuilder> tokens = new HashMap<>();
        tokens.put("typ JWT", userToken(id, TENANT_A).header().type("JWT").and());
        tokens.put("no typ", Jwts.builder().header().keyId(keys.getKeyId()).and().issuer(ISSUER).subject(id)
                .audience().add("auth-api").and().claim("tenant_id", TENANT_A).claim("sid", "s")
                .expiration(Date.from(Instant.now().plusSeconds(300))));
        tokens.put("username as subject", userToken("bob", TENANT_A));
        tokens.put("no session", userToken(id, TENANT_A).claim("sid", null)); // null removes the claim
        tokens.put("client_id present", userToken(id, TENANT_A).claim("client_id", "core-platform"));
        tokens.put("two audiences", userToken(id, TENANT_A).audience().add("core-platform-api").and());
        for (Map.Entry<String, JwtBuilder> token : tokens.entrySet()) {
            String jwt = token.getValue().signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
            assertThat(status(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)))
                    .as(token.getKey()).isEqualTo(401);
        }
        assertThat(status(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, bearer(id, TENANT_A)))).isEqualTo(200);
    }

    @Test
    void aTokenWhoseTenantIsNotTheUsersGrantsNothing() throws Exception {
        assertThat(status(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, bearer(ids.get("alice@A"), TENANT_B))))
                .isEqualTo(403);
    }

    // ------------------------------------------------------------------ service tokens (D6)

    @Test
    void serviceTokenIsIssuedForAllowedScopes() throws Exception {
        MvcResult result = token(basic("core-platform", CLIENT_SECRET),
                "grant_type=client_credentials&scope=authz.context.read", 200);
        assertThat(result.getResponse().getHeader(HttpHeaders.CACHE_CONTROL)).contains("no-store");
        String body = body(result);
        assertThat(body).contains("\"token_type\":\"Bearer\"").contains("\"expires_in\":300")
                .contains("\"scope\":\"authz.context.read\"");

        Jws<Claims> jws = parse(field(body, "access_token"));
        Claims c = jws.getPayload();
        assertThat(jws.getHeader().getType()).isEqualTo("at+jwt");
        assertThat(c.getAudience()).containsExactly("auth-internal-api");
        assertThat(c.getSubject()).isEqualTo("core-platform");
        assertThat(c.get("client_id", String.class)).isEqualTo("core-platform");
        assertThat(c.get("scope", String.class)).isEqualTo("authz.context.read");
        assertThat(c).doesNotContainKeys("tenant_id", "sid", "role", "permissions");
    }

    @Test
    void tokenEndpointErrorsFollowRfc6749() throws Exception {
        String ok = "grant_type=client_credentials&scope=authz.context.read";
        assertThat(oauthError(token(basic("core-platform", "wrong"), ok, 401))).isEqualTo("invalid_client");
        assertThat(oauthError(token(basic("nobody", CLIENT_SECRET), ok, 401))).isEqualTo("invalid_client");
        assertThat(oauthError(token(basic("retired-service", CLIENT_SECRET), ok, 401))).isEqualTo("invalid_client");
        assertThat(oauthError(token(null, ok, 401))).isEqualTo("invalid_client");
        assertThat(oauthError(token(bearer(ids.get("bob@A"), TENANT_A), ok, 401))).isEqualTo("invalid_client");
        assertThat(token(basic("nobody", CLIENT_SECRET), ok, 401).getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .startsWith("Basic");

        String client = basic("core-platform", CLIENT_SECRET);
        assertThat(oauthError(token(client, "grant_type=password&scope=authz.context.read", 400)))
                .isEqualTo("unsupported_grant_type");
        assertThat(oauthError(token(client, "scope=authz.context.read", 400))).isEqualTo("invalid_request");
        assertThat(oauthError(token(client, "grant_type=client_credentials", 400))).isEqualTo("invalid_scope");
        assertThat(oauthError(token(client, "grant_type=client_credentials&scope=authz.version.read", 400)))
                .isEqualTo("invalid_scope");
        assertThat(oauthError(token(client, "grant_type=client_credentials&scope=admin.everything", 400)))
                .isEqualTo("invalid_scope");
        assertThat(oauthError(token(client, ok + "&client_secret=" + CLIENT_SECRET, 400))).isEqualTo("invalid_request");
    }

    @Test
    void serviceAndUserTokensStayOnTheirOwnChains() throws Exception {
        String serviceToken = field(body(token(basic("core-platform", CLIENT_SECRET),
                "grant_type=client_credentials&scope=authz.context.read directory.read", 200)), "access_token");
        String userToken = accessToken(refresh(refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200)), "auth-api", 200));

        expect(get("/api/admin/users/directory").header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken), 401);
        expect(get("/internal/anything").header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken), 401);
        expect(get("/internal/anything"), 401);
        // Authenticated on the internal chain; there are no internal endpoints yet (Phase 2).
        expect(get("/internal/anything").header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken), 404);
    }

    // ------------------------------------------------------------------ chains

    @Test
    void tokenIssuanceIgnoresAnyBearerToken() throws Exception {
        for (String bearer : new String[]{"Bearer garbage", bearer(ids.get("bob@A"), TENANT_A)}) {
            MvcResult login = expect(post("/api/auth/login", loginJson(TENANT_A, "bob", PASSWORD_A, null))
                    .header(HttpHeaders.AUTHORIZATION, bearer), 200);
            Cookie cookie = refreshCookie(login);
            expect(post("/api/auth/refresh", null).cookie(cookie).header(HttpHeaders.ORIGIN, ORIGIN)
                    .header(HttpHeaders.AUTHORIZATION, bearer), 200);
            expect(post("/api/auth/logout", null).header(HttpHeaders.ORIGIN, ORIGIN)
                    .header(HttpHeaders.AUTHORIZATION, bearer), 200);
        }
    }

    @Test
    void unmatchedPathsAreDenied() throws Exception {
        String token = bearer(ids.get("bob@A"), TENANT_A);
        for (String path : new String[]{"/", "/api/anything", "/api/auth/register", "/actuator/env", "/h2-console"}) {
            assertThat(status(get(path))).as(path).isEqualTo(403);
            assertThat(status(get(path).header(HttpHeaders.AUTHORIZATION, token))).as(path).isEqualTo(403);
        }
        expect(post("/api/tenants", "{}"), 403);
    }

    // ------------------------------------------------------------------ rate limits

    @Test
    void repeatedLoginFailuresForOneAccountAreThrottled() throws Exception {
        for (int i = 0; i < 5; i++) {
            login(TENANT_A, "frank", "wrong-" + i, null, 401);
        }
        MvcResult blocked = login(TENANT_A, "frank", PASSWORD_A, null, 429);
        assertThat(Long.parseLong(blocked.getResponse().getHeader("Retry-After"))).isPositive();
        // Other accounts are not affected.
        login(TENANT_A, "bob", PASSWORD_A, null, 200);
    }

    // ------------------------------------------------------------------ password reset

    @Test
    void resetRequestAnswersTheSameWayAndNeverReturnsTheCode() throws Exception {
        String existing = body(post("/api/auth/reset-password/request",
                "{\"tenantId\":\"" + TENANT_A + "\",\"username\":\"bob\",\"email\":\"bob@example.com\"}"), 200);
        String unknown = body(post("/api/auth/reset-password/request",
                "{\"tenantId\":\"" + TENANT_A + "\",\"username\":\"nobody\",\"email\":\"nobody@example.com\"}"), 200);
        String wrongTenant = body(post("/api/auth/reset-password/request",
                "{\"tenantId\":\"" + TENANT_B + "\",\"username\":\"bob\",\"email\":\"bob@example.com\"}"), 200);

        assertThat(withoutTimestamp(existing)).isEqualTo(withoutTimestamp(unknown)).isEqualTo(withoutTimestamp(wrongTenant));
        assertThat(existing).doesNotContain("otp");
        assertThat(resetTokens.findAll()).hasSize(1);
    }

    @Test
    void confirmedResetChangesThePasswordAndEndsEverySession() throws Exception {
        Cookie session = refreshCookie(login(TENANT_A, "bob", PASSWORD_A, null, 200));
        resetTokens.save(new PasswordResetTokenEntity(UUID.randomUUID().toString(), ids.get("bob@A"),
                passwordEncoder.encode("123456"), Instant.now().plus(5, ChronoUnit.MINUTES)));

        // Same username, other tenant: the code is not valid there.
        body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_B, "bob", "123456")), 400);
        body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_A, "bob", "654321")), 400);
        body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_A, "bob", "123456")), 200);

        login(TENANT_A, "bob", "Kx-reset-pass-4!", null, 200);
        refresh(session, null, 401);
        // The code is single-use.
        body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_A, "bob", "123456")), 400);
    }

    @Test
    void guessingResetCodesIsThrottled() throws Exception {
        resetTokens.save(new PasswordResetTokenEntity(UUID.randomUUID().toString(), ids.get("carol@A"),
                passwordEncoder.encode("123456"), Instant.now().plus(5, ChronoUnit.MINUTES)));
        for (int i = 0; i < 5; i++) {
            body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_A, "carol", "00000" + i)), 400);
        }
        body(post("/api/auth/reset-password/confirm", confirmJson(TENANT_A, "carol", "123456")), 429);
    }

    // ------------------------------------------------------------------ helpers

    private void user(String key, String tenantId, String username, String password, RoleEntity role, boolean enabled) {
        UserAccountEntity u = new UserAccountEntity(UUID.randomUUID().toString(), tenantId, username,
                username + "@example.com", passwordEncoder.encode(password));
        u.getRoles().add(role);
        u.setEnabled(enabled);
        ids.put(key, users.save(u).getId());
    }

    private JwtBuilder userToken(String subject, String tenantId) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(keys.getKeyId()).type("at+jwt").and()
                .issuer(ISSUER)
                .subject(subject)
                .audience().add("auth-api").and()
                .claim("tenant_id", tenantId)
                .claim("sid", UUID.randomUUID().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(300)));
    }

    private String bearer(String subject, String tenantId) {
        return "Bearer " + userToken(subject, tenantId).signWith(keys.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    private static String loginJson(String tenantId, String username, String password, String audience) {
        return "{" + (tenantId == null ? "" : "\"tenantId\":\"" + tenantId + "\",")
                + "\"username\":\"" + username + "\",\"password\":\"" + password + "\""
                + (audience == null ? "" : ",\"audience\":\"" + audience + "\"") + "}";
    }

    private static String confirmJson(String tenantId, String username, String otp) {
        return "{\"tenantId\":\"" + tenantId + "\",\"username\":\"" + username + "\",\"otp\":\"" + otp
                + "\",\"newPassword\":\"Kx-reset-pass-4!\"}";
    }

    private MvcResult login(String tenantId, String username, String password, String audience, int expected) throws Exception {
        return expect(post("/api/auth/login", loginJson(tenantId, username, password, audience)), expected);
    }

    private MvcResult refresh(Cookie cookie, String audience, int expected) throws Exception {
        MockHttpServletRequestBuilder call = post("/api/auth/refresh",
                audience == null ? null : "{\"audience\":\"" + audience + "\"}")
                .cookie(cookie).header(HttpHeaders.ORIGIN, ORIGIN);
        return expect(call, expected);
    }

    private MvcResult token(String authorization, String form, int expected) throws Exception {
        MockHttpServletRequestBuilder call = request(HttpMethod.POST, "/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED).content(form);
        if (authorization != null) {
            call.header(HttpHeaders.AUTHORIZATION, authorization);
        }
        return expect(call, expected);
    }

    private static String basic(String clientId, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    private MvcResult expect(MockHttpServletRequestBuilder call, int expected) throws Exception {
        MvcResult result = mvc.perform(call).andReturn();
        assertThat(result.getResponse().getStatus())
                .as(result.getRequest().getMethod() + " " + result.getRequest().getRequestURI() + " -> "
                        + result.getResponse().getContentAsString())
                .isEqualTo(expected);
        return result;
    }

    private String body(MockHttpServletRequestBuilder call, int expected) throws Exception {
        return body(expect(call, expected));
    }

    private static String body(MvcResult result) throws Exception {
        return result.getResponse().getContentAsString();
    }

    private int status(MockHttpServletRequestBuilder call) throws Exception {
        return mvc.perform(call).andReturn().getResponse().getStatus();
    }

    private static Cookie refreshCookie(MvcResult result) {
        Cookie cookie = result.getResponse().getCookie("refreshToken");
        assertThat(cookie).as("refreshToken cookie").isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        return new Cookie(cookie.getName(), cookie.getValue());
    }

    private static String accessToken(MvcResult result) throws Exception {
        return field(body(result), "accessToken");
    }

    private static String oauthError(MvcResult result) throws Exception {
        return field(body(result), "error");
    }

    private static String message(String json) {
        return field(json, "message");
    }

    private static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }

    private static String withoutTimestamp(String json) {
        return json.replaceAll("\"timestamp\"\\s*:\\s*\"[^\"]*\"", "");
    }

    private Jws<Claims> parse(String jwt) {
        return Jwts.parser().verifyWith(keys.getPublicKey()).build().parseSignedClaims(jwt);
    }

    private Claims claims(String jwt) {
        return parse(jwt).getPayload();
    }

    private static MockHttpServletRequestBuilder get(String path) {
        return request(HttpMethod.GET, path);
    }

    private static MockHttpServletRequestBuilder post(String path, String json) {
        MockHttpServletRequestBuilder builder = request(HttpMethod.POST, path);
        if (json != null) {
            builder.contentType(MediaType.APPLICATION_JSON).content(json);
        }
        return builder;
    }
}
