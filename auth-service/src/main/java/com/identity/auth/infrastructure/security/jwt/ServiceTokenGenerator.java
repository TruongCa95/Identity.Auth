package com.identity.auth.infrastructure.security.jwt;

import java.util.Date;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.identity.auth.domain.port.out.TokenGenerator.IssuedAccessToken;

import io.jsonwebtoken.Jwts;

/**
 * Signs service tokens ({@code client_credentials}): {@code typ=at+jwt}, {@code aud} = the internal API,
 * {@code sub} = {@code client_id}, a space-separated {@code scope}, and no tenant or session.
 */
@Component
public class ServiceTokenGenerator {

    private final RsaKeyProvider rsaKeyProvider;
    private final String issuer;
    private final String audience;
    private final long lifetimeMs;

    public ServiceTokenGenerator(RsaKeyProvider rsaKeyProvider,
                                 @Value("${jwt.issuer:https://auth.company.com}") String issuer,
                                 @Value("${jwt.audiences.internal:auth-internal-api}") String audience,
                                 @Value("${jwt.service-expiration-ms:300000}") long lifetimeMs) {
        this.rsaKeyProvider = rsaKeyProvider;
        this.issuer = issuer;
        this.audience = audience;
        this.lifetimeMs = lifetimeMs;
    }

    public IssuedAccessToken generate(String clientId, Set<String> scopes) {
        Date now = new Date();
        String scope = String.join(" ", new TreeSet<>(scopes));
        String token = Jwts.builder()
                .header()
                    .keyId(rsaKeyProvider.getKeyId())
                    .type(JwtTokenGenerator.ACCESS_TOKEN_TYPE)
                    .and()
                .issuer(issuer)
                .subject(clientId)
                .audience().add(audience).and()
                .claim("client_id", clientId)
                .claim("scope", scope)
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .notBefore(now)
                .expiration(new Date(now.getTime() + lifetimeMs))
                .signWith(rsaKeyProvider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
        return new IssuedAccessToken(token, audience, lifetimeMs / 1000);
    }
}
