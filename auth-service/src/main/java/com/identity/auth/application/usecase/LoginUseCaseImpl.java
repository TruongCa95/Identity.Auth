package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

public class LoginUseCaseImpl implements LoginUseCase {
    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final TokenGenerator tokenGenerator;
    private final RefreshTokenRepository refreshTokenRepository;

    public LoginUseCaseImpl(UserCredentialRepository userCredentialRepository,
                            PasswordEncoderPort passwordEncoder,
                            TokenGenerator tokenGenerator,
                            RefreshTokenRepository refreshTokenRepository) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenGenerator = tokenGenerator;
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public AuthenticationResult login(LoginRequest request) {
        UserAccount user = userCredentialRepository.findByUsername(request.getUsername())
                .orElseThrow(InvalidCredentialsException::new);

        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }

        String accessToken = tokenGenerator.generateAccessToken(user);

        // Expiry for Refresh Token: 7 days
        Instant refreshExpiry = Instant.now().plus(7, ChronoUnit.DAYS);
        RefreshToken refreshToken = new RefreshToken(user.getUsername(), user.getTenantId(), refreshExpiry);
        refreshTokenRepository.save(refreshToken);

        return new AuthenticationResult(accessToken, "Bearer", 900, refreshToken);
    }
}
