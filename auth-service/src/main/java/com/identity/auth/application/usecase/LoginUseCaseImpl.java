package com.identity.auth.application.usecase;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.TokenGenerator.IssuedAccessToken;
import com.identity.auth.domain.port.out.UserCredentialRepository;

/**
 * Login with tenant, username and password. Every failure (unknown tenant, unknown or inactive user, inactive
 * tenant, wrong password) gives the same error, and an unknown user still costs one password-hash comparison,
 * so neither the response nor its timing tells which accounts exist.
 */
public class LoginUseCaseImpl implements LoginUseCase {

    public static final Duration REFRESH_TOKEN_LIFETIME = Duration.ofDays(7);

    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final TokenGenerator tokenGenerator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final String dummyHash;

    public LoginUseCaseImpl(UserCredentialRepository userCredentialRepository,
                            PasswordEncoderPort passwordEncoder,
                            TokenGenerator tokenGenerator,
                            RefreshTokenRepository refreshTokenRepository) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenGenerator = tokenGenerator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    @Override
    public AuthenticationResult login(LoginRequest request) {
        String audience = request.getAudience() == null || request.getAudience().isBlank()
                ? tokenGenerator.defaultAudience() : request.getAudience();
        if (!tokenGenerator.isUserAudience(audience)) {
            throw new IllegalArgumentException("Unsupported audience");
        }
        String password = request.getPassword() == null ? "" : request.getPassword();

        UserAccount user = userCredentialRepository
                .findActiveByTenantAndUsername(request.getTenantId(), request.getUsername())
                .orElse(null);
        if (user == null) {
            passwordEncoder.matches(password, dummyHash);
            throw new InvalidCredentialsException();
        }
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }

        RefreshToken.Issued refresh = RefreshToken.issueNewSession(user.getId(), user.getTenantId(),
                Instant.now().plus(REFRESH_TOKEN_LIFETIME));
        refreshTokenRepository.save(refresh.token(), refresh.hash());

        IssuedAccessToken accessToken = tokenGenerator.generateAccessToken(user, audience, refresh.token().getFamilyId());
        return new AuthenticationResult(accessToken, refresh.secret(), refresh.token().getExpiresAt());
    }
}
