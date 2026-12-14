package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.UserCredentialRepository;

public class ChangePasswordUseCaseImpl implements ChangePasswordUseCase {

    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;

    public ChangePasswordUseCaseImpl(
            UserCredentialRepository userCredentialRepository,
            PasswordEncoderPort passwordEncoder) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public ApiResponse<Void> changePassword(String currentUsername, String currentPassword, String newPassword) {
        if (currentPassword == null || currentPassword.isBlank()) {
            throw new IllegalArgumentException("Current password is required");
        }
        if (newPassword == null || newPassword.isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }

        // Find user through domain port (respects enabled/locked filters)
        UserAccount user = userCredentialRepository.findByUsername(currentUsername)
                .orElseThrow(() -> new InvalidCredentialsException("User not found"));

        // Verify current password
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new IllegalArgumentException("Incorrect current password");
        }

        // Encode and update new password
        String newPasswordHash = passwordEncoder.encode(newPassword);
        userCredentialRepository.updatePassword(currentUsername, newPasswordHash);

        return ApiResponse.success("Password changed successfully");
    }
}
