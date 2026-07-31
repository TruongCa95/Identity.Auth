package com.identity.auth.interfaces.rest;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.application.dto.LoginResponse;
import com.identity.auth.application.usecase.LoginUseCase;
import com.identity.auth.application.usecase.LogoutUseCase;
import com.identity.auth.application.usecase.RefreshTokenUseCase;
import com.identity.auth.infrastructure.security.CookieUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.core.context.SecurityContextHolder;
import java.util.Map;
import java.util.NoSuchElementException;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Login, Refresh Token Rotation, and Logout APIs")
public class AuthController {

    private final LoginUseCase loginUseCase;
    private final RefreshTokenUseCase refreshTokenUseCase;
    private final LogoutUseCase logoutUseCase;
    private final CookieUtils cookieUtils;
    private final SpringDataUserCredentialRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(LoginUseCase loginUseCase,
                          RefreshTokenUseCase refreshTokenUseCase,
                          LogoutUseCase logoutUseCase,
                          CookieUtils cookieUtils,
                          SpringDataUserCredentialRepository userRepository,
                          PasswordEncoder passwordEncoder) {
        this.loginUseCase = loginUseCase;
        this.refreshTokenUseCase = refreshTokenUseCase;
        this.logoutUseCase = logoutUseCase;
        this.cookieUtils = cookieUtils;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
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
        String currentPassword = request.get("currentPassword");
        String newPassword = request.get("newPassword");

        if (currentPassword == null || currentPassword.isBlank()) {
            throw new IllegalArgumentException("Current password is required");
        }
        if (newPassword == null || newPassword.isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }

        String username = SecurityContextHolder.getContext().getAuthentication().getName();
        UserAccountEntity user = userRepository.findByUsername(username)
                .orElseThrow(() -> new NoSuchElementException("User not found: " + username));

        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new IllegalArgumentException("Incorrect current password");
        }

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        return ResponseEntity.ok(ApiResponse.success("Password changed successfully"));
    }

    @PostMapping("/reset-password")
    @Operation(summary = "Reset password using registered email verification")
    public ResponseEntity<ApiResponse<Void>> resetPassword(@RequestBody Map<String, String> request) {
        String username = request.get("username");
        String email = request.get("email");
        String newPassword = request.get("newPassword");

        if (username == null || username.isBlank() || email == null || email.isBlank() || newPassword == null || newPassword.isBlank()) {
            throw new IllegalArgumentException("Username, email, and new password are required");
        }

        UserAccountEntity user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("Username or email is incorrect"));

        if (user.getEmail() == null || !email.equalsIgnoreCase(user.getEmail())) {
            throw new IllegalArgumentException("Username or email is incorrect");
        }

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        return ResponseEntity.ok(ApiResponse.success("Password reset successfully"));
    }
}
