package com.identity.auth.application.usecase;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ResetPasswordRequest;
import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;

/**
 * Starts a password reset. The answer is the same whether or not the account exists, so it cannot be used to find
 * accounts. The one-time code must reach the user through a channel only they control (email); it is returned in
 * the response only when {@code exposeOtp} is set, which is for local development and must never be on elsewhere.
 */
public class RequestPasswordResetUseCaseImpl implements RequestPasswordResetUseCase {

    public static final String GENERIC_MESSAGE =
            "If the account exists, a one-time code has been sent to its email address.";
    private static final int OTP_EXPIRY_MINUTES = 5;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserCredentialRepository userCredentialRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final boolean exposeOtp;

    public RequestPasswordResetUseCaseImpl(UserCredentialRepository userCredentialRepository,
                                           PasswordResetTokenRepository passwordResetTokenRepository,
                                           PasswordEncoderPort passwordEncoder,
                                           boolean exposeOtp) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.exposeOtp = exposeOtp;
    }

    @Override
    public ApiResponse<Map<String, String>> requestReset(ResetPasswordRequest request) {
        if (isBlank(request.getTenantId()) || isBlank(request.getUsername()) || isBlank(request.getEmail())) {
            throw new IllegalArgumentException("Tenant, username and email are required");
        }

        var user = userCredentialRepository.findActiveByTenantAndUsername(request.getTenantId(), request.getUsername())
                .filter(u -> u.getEmail() != null && u.getEmail().equalsIgnoreCase(request.getEmail().trim()));
        if (user.isEmpty()) {
            return ApiResponse.success(GENERIC_MESSAGE, Map.of());
        }

        String otp = String.valueOf(SECURE_RANDOM.nextInt(900_000) + 100_000);
        Instant expiresAt = Instant.now().plus(OTP_EXPIRY_MINUTES, ChronoUnit.MINUTES);
        passwordResetTokenRepository.save(new PasswordResetToken(user.get().getId(), passwordEncoder.encode(otp), expiresAt));

        // TODO(ops): deliver the code by email; until then a reset cannot be completed outside development.
        return exposeOtp
                ? ApiResponse.success(GENERIC_MESSAGE, Map.of("otp", otp, "expiresInMinutes", String.valueOf(OTP_EXPIRY_MINUTES)))
                : ApiResponse.success(GENERIC_MESSAGE, Map.of());
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
