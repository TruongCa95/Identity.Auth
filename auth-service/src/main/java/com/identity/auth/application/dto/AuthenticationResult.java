package com.identity.auth.application.dto;

import com.identity.auth.domain.model.RefreshToken;

public class AuthenticationResult {
    private final String accessToken;
    private final String tokenType;
    private final long expiresIn;
    private final RefreshToken refreshToken;

    public AuthenticationResult(String accessToken, String tokenType, long expiresIn, RefreshToken refreshToken) {
        this.accessToken = accessToken;
        this.tokenType = tokenType;
        this.expiresIn = expiresIn;
        this.refreshToken = refreshToken;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    public long getExpiresIn() {
        return expiresIn;
    }

    public RefreshToken getRefreshToken() {
        return refreshToken;
    }
}
