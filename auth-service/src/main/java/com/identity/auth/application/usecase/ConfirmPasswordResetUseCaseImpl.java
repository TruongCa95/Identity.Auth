package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ConfirmResetPasswordRequest;
import com.identity.auth.domain.exception.InvalidOtpException;
import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;

public class ConfirmPasswordResetUseCaseImpl implements ConfirmPasswordResetUseCase {

    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;

    public ConfirmPasswordResetUseCaseImpl(
            PasswordResetTokenRepository passwordResetTokenRepository,
            UserCredentialRepository userCredentialRepository,
            PasswordEncoderPort passwordEncoder) {
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public ApiResponse<Void> confirmReset(ConfirmResetPasswordRequest request) {
        if (request.getUsername() == null || request.getUsername().isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        if (request.getOtp() == null || request.getOtp().isBlank()) {
            throw new IllegalArgumentException("OTP is required");
        }
        if (request.getNewPassword() == null || request.getNewPassword().isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }

        // Find latest active (not used, not expired) reset token for this user
        PasswordResetToken token = passwordResetTokenRepository
                .findLatestActiveByUsername(request.getUsername())
                .orElseThrow(() -> new InvalidOtpException("No active password reset request found. Please request a new OTP."));

        // Verify OTP matches the stored hash
        if (!passwordEncoder.matches(request.getOtp(), token.getOtpHash())) {
            throw new InvalidOtpException("Invalid OTP code");
        }

        // Double-check expiration (defense in depth)
        if (token.isExpired()) {
            throw new InvalidOtpException("OTP has expired. Please request a new one.");
        }

        // Mark token as used to prevent reuse
        passwordResetTokenRepository.markAsUsed(token.getId());

        // Encode and update the new password
        String newPasswordHash = passwordEncoder.encode(request.getNewPassword());
        userCredentialRepository.updatePassword(request.getUsername(), newPasswordHash);

        return ApiResponse.success("Password reset successfully");
    }
}
