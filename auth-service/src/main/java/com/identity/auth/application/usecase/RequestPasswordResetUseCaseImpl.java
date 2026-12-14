package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ResetPasswordRequest;
import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

public class RequestPasswordResetUseCaseImpl implements RequestPasswordResetUseCase {

    private static final int OTP_LENGTH = 6;
    private static final int OTP_EXPIRY_MINUTES = 5;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserCredentialRepository userCredentialRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final PasswordEncoderPort passwordEncoder;

    public RequestPasswordResetUseCaseImpl(
            UserCredentialRepository userCredentialRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasswordEncoderPort passwordEncoder) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public ApiResponse<Map<String, String>> requestReset(ResetPasswordRequest request) {
        if (request.getUsername() == null || request.getUsername().isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        if (request.getEmail() == null || request.getEmail().isBlank()) {
            throw new IllegalArgumentException("Email is required");
        }

        // Verify username + email combination exists
        if (!userCredentialRepository.existsByUsernameAndEmail(request.getUsername(), request.getEmail())) {
            throw new IllegalArgumentException("Username or email is incorrect");
        }

        // Generate 6-digit OTP
        String otp = generateOtp();

        // Hash OTP before storing
        String otpHash = passwordEncoder.encode(otp);

        // Create and save password reset token (expires in 5 minutes)
        Instant expiresAt = Instant.now().plus(OTP_EXPIRY_MINUTES, ChronoUnit.MINUTES);
        PasswordResetToken token = new PasswordResetToken(request.getUsername(), otpHash, expiresAt);
        passwordResetTokenRepository.save(token);

        // DEV MODE: Return OTP in response (production should send via email)
        return ApiResponse.success(
                "OTP has been generated. In production, this will be sent to your email.",
                Map.of("otp", otp, "expiresInMinutes", String.valueOf(OTP_EXPIRY_MINUTES))
        );
    }

    private String generateOtp() {
        int otp = SECURE_RANDOM.nextInt(900_000) + 100_000; // 100000 - 999999
        return String.valueOf(otp);
    }
}
