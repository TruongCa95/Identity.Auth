package com.identity.auth.infrastructure.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Component
public class CookieUtils {

    private final boolean secureCookie;
    private final String sameSite;

    public CookieUtils(
            @Value("${cookie.secure:true}") boolean secureCookie,
            @Value("${cookie.samesite:Strict}") String sameSite) {
        this.secureCookie = secureCookie;
        this.sameSite = sameSite;
    }

    public ResponseCookie createRefreshTokenCookie(String tokenValue, long maxAgeSeconds) {
        return ResponseCookie.from("refreshToken", tokenValue)
                .httpOnly(true)
                .secure(secureCookie)
                .sameSite(sameSite)
                .path("/api/auth")
                .maxAge(Duration.ofSeconds(maxAgeSeconds))
                .build();
    }

    public ResponseCookie createCleanRefreshTokenCookie() {
        return ResponseCookie.from("refreshToken", "")
                .httpOnly(true)
                .secure(secureCookie)
                .sameSite(sameSite)
                .path("/api/auth")
                .maxAge(0)
                .build();
    }
}
