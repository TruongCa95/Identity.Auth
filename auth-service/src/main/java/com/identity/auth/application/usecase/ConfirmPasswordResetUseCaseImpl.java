package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ConfirmResetPasswordRequest;
import com.identity.auth.domain.exception.InvalidOtpException;
import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;

/** Completes a reset with the one-time code. Every failure gives the same error; success ends all sessions. */
public class ConfirmPasswordResetUseCaseImpl implements ConfirmPasswordResetUseCase {

    private static final String INVALID = "The code is invalid or has expired. Please request a new one.";

    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final RefreshTokenRepository refreshTokenRepository;

    public ConfirmPasswordResetUseCaseImpl(PasswordResetTokenRepository passwordResetTokenRepository,
                                           UserCredentialRepository userCredentialRepository,
                                           PasswordEncoderPort passwordEncoder,
                                           RefreshTokenRepository refreshTokenRepository) {
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public ApiResponse<Void> confirmReset(ConfirmResetPasswordRequest request) {
        if (request.getNewPassword() == null || request.getNewPassword().isBlank()) {
            throw new IllegalArgumentException("New password is required");
        }
        if (request.getOtp() == null || request.getOtp().isBlank()) {
            throw new InvalidOtpException(INVALID);
        }

        UserAccount user = userCredentialRepository
                .findActiveByTenantAndUsername(request.getTenantId(), request.getUsername())
                .orElseThrow(() -> new InvalidOtpException(INVALID));
        PasswordResetToken token = passwordResetTokenRepository.findLatestActiveByUserId(user.getId())
                .filter(PasswordResetToken::isActive)
                .orElseThrow(() -> new InvalidOtpException(INVALID));
        if (!passwordEncoder.matches(request.getOtp(), token.getOtpHash())) {
            throw new InvalidOtpException(INVALID);
        }

        passwordResetTokenRepository.markAsUsed(token.getId());
        userCredentialRepository.updatePassword(user.getId(), passwordEncoder.encode(request.getNewPassword()));
        refreshTokenRepository.revokeAllForUser(user.getId());
        return ApiResponse.success("Password reset successfully");
    }
}
