package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.PasswordPolicy;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;

public class ChangePasswordUseCaseImpl implements ChangePasswordUseCase {

    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final RefreshTokenRepository refreshTokenRepository;

    public ChangePasswordUseCaseImpl(UserCredentialRepository userCredentialRepository,
                                     PasswordEncoderPort passwordEncoder,
                                     RefreshTokenRepository refreshTokenRepository) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public ApiResponse<Void> changePassword(String userId, String sessionId, String currentPassword, String newPassword) {
        if (currentPassword == null || currentPassword.isBlank()) {
            throw new IllegalArgumentException("Current password is required");
        }
        UserAccount user = userCredentialRepository.findActiveById(userId)
                .orElseThrow(() -> new InvalidCredentialsException("User not found"));
        PasswordPolicy.requireValid(newPassword, user.getUsername());
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new IllegalArgumentException("Incorrect current password");
        }
        userCredentialRepository.updatePassword(user.getId(), passwordEncoder.encode(newPassword));
        // Whoever else holds a session (a stolen refresh cookie, another device) is signed out.
        refreshTokenRepository.revokeAllForUserExcept(user.getId(), sessionId);
        return ApiResponse.success("Password changed successfully");
    }
}
