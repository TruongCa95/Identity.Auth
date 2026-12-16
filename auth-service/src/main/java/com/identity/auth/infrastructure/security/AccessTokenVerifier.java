package com.identity.auth.infrastructure.security;

import java.util.Arrays;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.identity.auth.infrastructure.security.JwtAuthenticationFilter.Kind;
import com.identity.auth.infrastructure.security.jwt.JwtTokenGenerator;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;

/**
 * Verifies an access token issued by this service. A token is accepted only when every check passes: header
 * {@code typ=at+jwt}, RS256 signature by the current key, a key id that is the current one and not compromised, the
 * expected issuer, exactly the expected audience, a valid lifetime, and the claims of the expected kind of caller:
 * <ul>
 *   <li>{@link Kind#USER}: {@code sub} is a user id (UUID), {@code tenant_id} and {@code sid} are present and there
 *       is no {@code client_id};</li>
 *   <li>{@link Kind#SERVICE}: {@code client_id} equals {@code sub}, {@code scope} is present and there is no
 *       {@code tenant_id}.</li>
 * </ul>
 * Role and permission claims are never read. Used by the security chains and, for subject tokens, by the internal
 * authorization API.
 */
public final class AccessTokenVerifier {

    static final String REQUIRED_ALGORITHM = "RS256";
    private static final long CLOCK_SKEW_SECONDS = 30;

    private final RsaKeyProvider rsaKeyProvider;
    private final String issuer;

    public AccessTokenVerifier(RsaKeyProvider rsaKeyProvider, String issuer) {
        this.rsaKeyProvider = rsaKeyProvider;
        this.issuer = issuer;
    }

    /**
     * @return a {@link TokenPrincipal} for {@link Kind#USER}, a {@link ServicePrincipal} for {@link Kind#SERVICE}
     * @throws io.jsonwebtoken.ExpiredJwtException when the token is valid but expired
     * @throws JwtException or {@link IllegalArgumentException} for any other rejection
     */
    public Object verify(String token, String audience, Kind kind) {
        Jws<Claims> jws = Jwts.parser()
                .verifyWith(rsaKeyProvider.getPublicKey())
                .requireIssuer(issuer)
                .clockSkewSeconds(CLOCK_SKEW_SECONDS)
                .build()
                .parseSignedClaims(token);

        if (!REQUIRED_ALGORITHM.equals(jws.getHeader().getAlgorithm())) {
            throw new JwtException("Unexpected signing algorithm");
        }
        if (!JwtTokenGenerator.ACCESS_TOKEN_TYPE.equals(jws.getHeader().getType())) {
            throw new JwtException("Not an access token");
        }
        String kid = jws.getHeader().getKeyId();
        if (kid == null || rsaKeyProvider.isCompromised(kid) || !kid.equals(rsaKeyProvider.getKeyId())) {
            throw new JwtException("Unknown or retired signing key");
        }

        Claims claims = jws.getPayload();
        // Exactly one audience, and it must be the expected one: a token for another API is never accepted.
        Set<String> audiences = claims.getAudience();
        if (audiences == null || audiences.size() != 1 || !audiences.contains(audience)) {
            throw new JwtException("Token is for another audience");
        }
        String subject = claims.getSubject();
        if (isBlank(subject)) {
            throw new JwtException("Token has no subject");
        }
        return kind == Kind.USER ? userPrincipal(claims, subject) : servicePrincipal(claims, subject);
    }

    private static TokenPrincipal userPrincipal(Claims claims, String subject) {
        String tenantId = claims.get("tenant_id", String.class);
        String sessionId = claims.get("sid", String.class);
        if (claims.containsKey("client_id")) {
            throw new JwtException("A service token is not a user token");
        }
        if (isBlank(tenantId) || isBlank(sessionId)) {
            throw new JwtException("User token has no tenant or session");
        }
        UUID.fromString(subject); // IllegalArgumentException: the subject must be a user id, never a username.
        return new TokenPrincipal(subject, tenantId, claims.get("preferred_username", String.class), sessionId);
    }

    private static ServicePrincipal servicePrincipal(Claims claims, String subject) {
        String clientId = claims.get("client_id", String.class);
        String scope = claims.get("scope", String.class);
        if (claims.containsKey("tenant_id") || claims.containsKey("sid")) {
            throw new JwtException("A user token is not a service token");
        }
        if (!subject.equals(clientId) || isBlank(scope)) {
            throw new JwtException("Service token has no client or scope");
        }
        Set<String> scopes = Arrays.stream(scope.trim().split("\\s+")).collect(Collectors.toUnmodifiableSet());
        return new ServicePrincipal(clientId, scopes);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
