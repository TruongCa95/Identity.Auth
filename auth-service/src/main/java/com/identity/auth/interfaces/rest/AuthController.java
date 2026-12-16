package com.identity.auth.interfaces.rest;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.application.dto.ConfirmResetPasswordRequest;
import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.application.dto.LoginResponse;
import com.identity.auth.application.dto.ResetPasswordRequest;
import com.identity.auth.application.usecase.ChangePasswordUseCase;
import com.identity.auth.application.usecase.ConfirmPasswordResetUseCase;
import com.identity.auth.application.usecase.LoginUseCase;
import com.identity.auth.application.usecase.LogoutUseCase;
import com.identity.auth.application.usecase.RefreshTokenUseCase;
import com.identity.auth.application.usecase.RequestPasswordResetUseCase;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.exception.InvalidOtpException;
import com.identity.auth.infrastructure.security.CookieUtils;
import com.identity.auth.infrastructure.security.CurrentUserAccess;
import com.identity.auth.infrastructure.security.TokenPrincipal;
import com.identity.auth.infrastructure.security.ratelimit.RateLimiter;
import com.identity.auth.infrastructure.security.ratelimit.RateLimiter.Bucket;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Login, Refresh Token Rotation, Logout, and Password Management APIs")
public class AuthController {

    /** Optional body of {@code /refresh}: the audience of the access token wanted (default: the business API). */
    public record RefreshRequest(String audience) {
    }

    private final LoginUseCase loginUseCase;
    private final RefreshTokenUseCase refreshTokenUseCase;
    private final LogoutUseCase logoutUseCase;
    private final ChangePasswordUseCase changePasswordUseCase;
    private final RequestPasswordResetUseCase requestPasswordResetUseCase;
    private final ConfirmPasswordResetUseCase confirmPasswordResetUseCase;
    private final CookieUtils cookieUtils;
    private final RateLimiter rateLimiter;
    private final CurrentUserAccess access;

    public AuthController(LoginUseCase loginUseCase,
                          RefreshTokenUseCase refreshTokenUseCase,
                          LogoutUseCase logoutUseCase,
                          ChangePasswordUseCase changePasswordUseCase,
                          RequestPasswordResetUseCase requestPasswordResetUseCase,
                          ConfirmPasswordResetUseCase confirmPasswordResetUseCase,
                          CookieUtils cookieUtils,
                          RateLimiter rateLimiter,
                          CurrentUserAccess access) {
        this.loginUseCase = loginUseCase;
        this.refreshTokenUseCase = refreshTokenUseCase;
        this.logoutUseCase = logoutUseCase;
        this.changePasswordUseCase = changePasswordUseCase;
        this.requestPasswordResetUseCase = requestPasswordResetUseCase;
        this.confirmPasswordResetUseCase = confirmPasswordResetUseCase;
        this.cookieUtils = cookieUtils;
        this.rateLimiter = rateLimiter;
        this.access = access;
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate (tenant, username, password) and set the HttpOnly refresh-token cookie")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest request) {
        String account = RateLimiter.accountKey(request.getTenantId(), request.getUsername());
        rateLimiter.check(Bucket.LOGIN_FAILURE, account);
        AuthenticationResult result;
        try {
            result = loginUseCase.login(request);
        } catch (InvalidCredentialsException e) {
            rateLimiter.recordFailure(Bucket.LOGIN_FAILURE, account);
            throw e;
        }
        rateLimiter.reset(Bucket.LOGIN_FAILURE, account);
        return withRefreshCookie(result);
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate the refresh token and issue an access token for the requested audience")
    public ResponseEntity<LoginResponse> refresh(
            @CookieValue(name = "refreshToken", required = false) String refreshToken,
            @RequestBody(required = false) RefreshRequest request) {
        AuthenticationResult result = refreshTokenUseCase.refresh(refreshToken, request == null ? null : request.audience());
        return withRefreshCookie(result);
    }

    @PostMapping("/logout")
    @Operation(summary = "End the session (revoke its refresh tokens) and delete the HttpOnly cookie")
    public ResponseEntity<ApiResponse<Void>> logout(
            @CookieValue(name = "refreshToken", required = false) String refreshToken) {
        logoutUseCase.logout(refreshToken);
        ResponseCookie cleanCookie = cookieUtils.createCleanRefreshTokenCookie();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cleanCookie.toString())
                .body(ApiResponse.success("Logged out successfully"));
    }

    @PostMapping("/change-password")
    @PreAuthorize("@access.isTenantMember()")
    @Operation(summary = "Change the signed-in user's password (needs an auth-api token); every other session ends")
    public ResponseEntity<ApiResponse<Void>> changePassword(@RequestBody Map<String, String> request) {
        TokenPrincipal principal = access.principal()
                .orElseThrow(() -> new AccessDeniedException("Authentication required"));
        return ResponseEntity.ok(changePasswordUseCase.changePassword(
                principal.userId(), principal.sessionId(), request.get("currentPassword"), request.get("newPassword")));
    }

    @PostMapping("/reset-password/request")
    @Operation(summary = "Request a password-reset code (same answer whether or not the account exists)")
    public ResponseEntity<ApiResponse<Map<String, String>>> requestPasswordReset(
            @RequestBody ResetPasswordRequest request) {
        return ResponseEntity.ok(requestPasswordResetUseCase.requestReset(request));
    }

    @PostMapping("/reset-password/confirm")
    @Operation(summary = "Confirm a password reset with the one-time code; ends every session of the user")
    public ResponseEntity<ApiResponse<Void>> confirmPasswordReset(
            @RequestBody ConfirmResetPasswordRequest request) {
        String account = RateLimiter.accountKey(request.getTenantId(), request.getUsername());
        rateLimiter.check(Bucket.RESET_FAILURE, account);
        try {
            ApiResponse<Void> response = confirmPasswordResetUseCase.confirmReset(request);
            rateLimiter.reset(Bucket.RESET_FAILURE, account);
            return ResponseEntity.ok(response);
        } catch (InvalidOtpException e) {
            rateLimiter.recordFailure(Bucket.RESET_FAILURE, account);
            throw e;
        }
    }

    private ResponseEntity<LoginResponse> withRefreshCookie(AuthenticationResult result) {
        long maxAge = Math.max(0, Duration.between(Instant.now(), result.getRefreshTokenExpiresAt()).toSeconds());
        ResponseCookie cookie = cookieUtils.createRefreshTokenCookie(result.getRefreshTokenSecret(), maxAge);
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(LoginResponse.from(result));
    }
}
