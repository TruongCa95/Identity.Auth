package com.identity.auth.application.dto;

public class LoginResponse {
    private final String accessToken;
    private final String tokenType;
    private final long expiresIn;
    private final String audience;

    public LoginResponse(String accessToken, String tokenType, long expiresIn, String audience) {
        this.accessToken = accessToken;
        this.tokenType = tokenType;
        this.expiresIn = expiresIn;
        this.audience = audience;
    }

    public static LoginResponse from(AuthenticationResult result) {
        return new LoginResponse(result.getAccessToken(), result.getTokenType(), result.getExpiresIn(), result.getAudience());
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

    public String getAudience() {
        return audience;
    }
}
