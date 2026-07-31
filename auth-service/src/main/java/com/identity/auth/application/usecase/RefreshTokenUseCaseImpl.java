package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

public class RefreshTokenUseCaseImpl implements RefreshTokenUseCase {

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserCredentialRepository userCredentialRepository;
    private final TokenGenerator tokenGenerator;

    public RefreshTokenUseCaseImpl(RefreshTokenRepository refreshTokenRepository,
                                  UserCredentialRepository userCredentialRepository,
                                  TokenGenerator tokenGenerator) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userCredentialRepository = userCredentialRepository;
        this.tokenGenerator = tokenGenerator;
    }

    @Override
    public AuthenticationResult refresh(String refreshTokenValue) {
        if (refreshTokenValue == null || refreshTokenValue.isBlank()) {
            throw new InvalidCredentialsException("Refresh token is missing");
        }

        RefreshToken existingToken = refreshTokenRepository.findByToken(refreshTokenValue)
                .orElseThrow(() -> new InvalidCredentialsException("Invalid refresh token"));

        // Reuse detection: If token was already USED or REVOKED, revoke the entire token family!
        if (existingToken.getStatus() == RefreshToken.TokenStatus.USED ||
            existingToken.getStatus() == RefreshToken.TokenStatus.REVOKED) {
            refreshTokenRepository.revokeFamily(existingToken.getFamilyId());
            throw new InvalidCredentialsException("Refresh token reuse detected. Session invalidated.");
        }

        if (existingToken.isExpired()) {
            existingToken.setStatus(RefreshToken.TokenStatus.REVOKED);
            refreshTokenRepository.save(existingToken);
            throw new InvalidCredentialsException("Refresh token expired");
        }

        // Mark old token as USED
        existingToken.setStatus(RefreshToken.TokenStatus.USED);
        refreshTokenRepository.save(existingToken);

        // Issue rotated Refresh Token with same familyId
        Instant newExpiry = Instant.now().plus(7, ChronoUnit.DAYS);
        RefreshToken rotatedToken = new RefreshToken(
                java.util.UUID.randomUUID().toString(),
                existingToken.getUsername(),
                existingToken.getTenantId(),
                existingToken.getFamilyId(),
                newExpiry,
                RefreshToken.TokenStatus.ACTIVE
        );
        refreshTokenRepository.save(rotatedToken);

        // Fetch UserAccount and generate new JWT Access Token
        UserAccount user = userCredentialRepository.findByUsername(existingToken.getUsername())
                .orElseThrow(() -> new InvalidCredentialsException("User not found"));

        String newAccessToken = tokenGenerator.generateAccessToken(user);

        return new AuthenticationResult(newAccessToken, "Bearer", 900, rotatedToken);
    }
}
