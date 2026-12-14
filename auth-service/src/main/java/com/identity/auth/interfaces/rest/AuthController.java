package com.identity.auth.interfaces.rest;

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
import com.identity.auth.infrastructure.security.CookieUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Login, Refresh Token Rotation, Logout, and Password Management APIs")
public class AuthController {

    private final LoginUseCase loginUseCase;
    private final RefreshTokenUseCase refreshTokenUseCase;
    private final LogoutUseCase logoutUseCase;
    private final ChangePasswordUseCase changePasswordUseCase;
    private final RequestPasswordResetUseCase requestPasswordResetUseCase;
    private final ConfirmPasswordResetUseCase confirmPasswordResetUseCase;
    private final CookieUtils cookieUtils;

    public AuthController(LoginUseCase loginUseCase,
                          RefreshTokenUseCase refreshTokenUseCase,
                          LogoutUseCase logoutUseCase,
                          ChangePasswordUseCase changePasswordUseCase,
                          RequestPasswordResetUseCase requestPasswordResetUseCase,
                          ConfirmPasswordResetUseCase confirmPasswordResetUseCase,
                          CookieUtils cookieUtils) {
        this.loginUseCase = loginUseCase;
        this.refreshTokenUseCase = refreshTokenUseCase;
        this.logoutUseCase = logoutUseCase;
        this.changePasswordUseCase = changePasswordUseCase;
        this.requestPasswordResetUseCase = requestPasswordResetUseCase;
        this.confirmPasswordResetUseCase = confirmPasswordResetUseCase;
        this.cookieUtils = cookieUtils;
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate user and set HttpOnly Refresh Token cookie")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest request) {
        AuthenticationResult result = loginUseCase.login(request);
        ResponseCookie cookie = cookieUtils.createRefreshTokenCookie(
                result.getRefreshToken().getToken(), 7 * 24 * 3600);

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(new LoginResponse(result.getAccessToken(), result.getTokenType()));
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate Refresh Token and issue new Access Token")
    public ResponseEntity<LoginResponse> refresh(
            @CookieValue(name = "refreshToken", required = false) String refreshToken) {
        AuthenticationResult result = refreshTokenUseCase.refresh(refreshToken);
        ResponseCookie cookie = cookieUtils.createRefreshTokenCookie(
                result.getRefreshToken().getToken(), 7 * 24 * 3600);

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(new LoginResponse(result.getAccessToken(), result.getTokenType()));
    }

    @PostMapping("/logout")
    @Operation(summary = "Invalidate Refresh Token and delete HttpOnly Cookie")
    public ResponseEntity<ApiResponse<Void>> logout(
            @CookieValue(name = "refreshToken", required = false) String refreshToken) {
        logoutUseCase.logout(refreshToken);
        ResponseCookie cleanCookie = cookieUtils.createCleanRefreshTokenCookie();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cleanCookie.toString())
                .body(ApiResponse.success("Logged out successfully"));
    }

    @PostMapping("/change-password")
    @Operation(summary = "Change logged in user's password")
    public ResponseEntity<ApiResponse<Void>> changePassword(
            @RequestBody Map<String, String> request) {
        String username = SecurityContextHolder.getContext().getAuthentication().getName();
        return ResponseEntity.ok(changePasswordUseCase.changePassword(
                username, request.get("currentPassword"), request.get("newPassword")));
    }

    @PostMapping("/reset-password/request")
    @Operation(summary = "Request password reset - generates OTP (returned in response for dev, emailed in production)")
    public ResponseEntity<ApiResponse<Map<String, String>>> requestPasswordReset(
            @RequestBody ResetPasswordRequest request) {
        return ResponseEntity.ok(requestPasswordResetUseCase.requestReset(request));
    }

    @PostMapping("/reset-password/confirm")
    @Operation(summary = "Confirm password reset with OTP and set new password")
    public ResponseEntity<ApiResponse<Void>> confirmPasswordReset(
            @RequestBody ConfirmResetPasswordRequest request) {
        return ResponseEntity.ok(confirmPasswordResetUseCase.confirmReset(request));
    }
}
