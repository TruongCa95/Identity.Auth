package com.identity.auth.application.dto;

import java.time.Instant;

import com.identity.auth.domain.port.out.TokenGenerator.IssuedAccessToken;

/** An access token for the response body and the refresh-token secret for the HttpOnly cookie. */
public class AuthenticationResult {
    private final IssuedAccessToken accessToken;
    private final String refreshTokenSecret;
    private final Instant refreshTokenExpiresAt;

    public AuthenticationResult(IssuedAccessToken accessToken, String refreshTokenSecret, Instant refreshTokenExpiresAt) {
        this.accessToken = accessToken;
        this.refreshTokenSecret = refreshTokenSecret;
        this.refreshTokenExpiresAt = refreshTokenExpiresAt;
    }

    public String getAccessToken() {
        return accessToken.value();
    }

    public String getAudience() {
        return accessToken.audience();
    }

    public String getTokenType() {
        return "Bearer";
    }

    public long getExpiresIn() {
        return accessToken.expiresInSeconds();
    }

    public String getRefreshTokenSecret() {
        return refreshTokenSecret;
    }

    public Instant getRefreshTokenExpiresAt() {
        return refreshTokenExpiresAt;
    }
}
