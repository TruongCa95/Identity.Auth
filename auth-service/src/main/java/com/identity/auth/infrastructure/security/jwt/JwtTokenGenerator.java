package com.identity.auth.infrastructure.security.jwt;

import java.util.Date;
import java.util.Map;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.TokenGenerator;

import io.jsonwebtoken.Jwts;

/**
 * Signs access tokens (RFC 9068 profile: header {@code typ=at+jwt}). User tokens carry
 * {@code iss, aud, sub (= user id), tenant_id, sid, jti, iat, nbf, exp}, plus {@code preferred_username} and
 * {@code email} for display. No role or permission is ever in a token (D9): every decision reads the permission
 * matrix, and the frontend asks /api/authorization/me and /api/admin/authorization/me.
 */
@Component
public class JwtTokenGenerator implements TokenGenerator {

    public static final String ACCESS_TOKEN_TYPE = "at+jwt";

    private final RsaKeyProvider rsaKeyProvider;
    private final String issuer;
    private final String businessAudience;
    private final Map<String, Long> lifetimesMs;

    public JwtTokenGenerator(
            RsaKeyProvider rsaKeyProvider,
            @Value("${jwt.issuer:https://auth.company.com}") String issuer,
            @Value("${jwt.audiences.business:core-platform-api}") String businessAudience,
            @Value("${jwt.audiences.admin:auth-api}") String adminAudience,
            @Value("${jwt.expiration-ms:900000}") long businessLifetimeMs,
            @Value("${jwt.admin-expiration-ms:300000}") long adminLifetimeMs) {
        this.rsaKeyProvider = rsaKeyProvider;
        this.issuer = issuer;
        this.businessAudience = businessAudience;
        this.lifetimesMs = Map.of(businessAudience, businessLifetimeMs, adminAudience, adminLifetimeMs);
    }

    @Override
    public String defaultAudience() {
        return businessAudience;
    }

    @Override
    public boolean isUserAudience(String audience) {
        return audience != null && lifetimesMs.containsKey(audience);
    }

    @Override
    public IssuedAccessToken generateAccessToken(UserAccount user, String audience, String sessionId) {
        if (!isUserAudience(audience)) {
            throw new IllegalArgumentException("Unsupported audience");
        }
        if (user.getId() == null || user.getTenantId() == null || sessionId == null) {
            throw new IllegalArgumentException("A user token needs a user id, a tenant and a session");
        }
        long lifetimeMs = lifetimesMs.get(audience);
        Date now = new Date();
        String token = Jwts.builder()
                .header()
                    .keyId(rsaKeyProvider.getKeyId())
                    .type(ACCESS_TOKEN_TYPE)
                    .and()
                .issuer(issuer)
                .subject(user.getId())
                .audience().add(audience).and()
                .claim("tenant_id", user.getTenantId())
                .claim("sid", sessionId)
                .claim("preferred_username", user.getUsername())
                .claim("email", user.getEmail())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .notBefore(now)
                .expiration(new Date(now.getTime() + lifetimeMs))
                .signWith(rsaKeyProvider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
        return new IssuedAccessToken(token, audience, lifetimeMs / 1000);
    }
}
