package com.identity.auth.infrastructure.security.jwt;

import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.TokenGenerator;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.UUID;

@Component
public class JwtTokenGenerator implements TokenGenerator {

    private final RsaKeyProvider rsaKeyProvider;
    private final String issuer;
    private final String audience;
    private final long expirationMs;

    public JwtTokenGenerator(
            RsaKeyProvider rsaKeyProvider,
            @Value("${jwt.issuer:https://auth.company.com}") String issuer,
            @Value("${jwt.audience:core-platform-api}") String audience,
            @Value("${jwt.expiration-ms:900000}") long expirationMs) {
        this.rsaKeyProvider = rsaKeyProvider;
        this.issuer = issuer;
        this.audience = audience;
        this.expirationMs = expirationMs;
    }

    @Override
    public String generateAccessToken(UserAccount userAccount) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMs);

        return Jwts.builder()
                .header()
                    .keyId(rsaKeyProvider.getKeyId())
                    .and()
                .issuer(issuer)
                .subject(userAccount.getUsername())
                .audience().add(audience).and()
                .claim("tenant_id", userAccount.getTenantId())
                .claim("email", userAccount.getEmail())
                .claim("role", userAccount.getRole())
                .claim("permissions", userAccount.getPermissions())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(rsaKeyProvider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
    }
}
