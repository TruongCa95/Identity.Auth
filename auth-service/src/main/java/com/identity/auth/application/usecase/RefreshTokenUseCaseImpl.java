package com.identity.auth.application.usecase;

import java.time.Instant;

import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.OpaqueToken;
import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.TokenGenerator.IssuedAccessToken;
import com.identity.auth.domain.port.out.UserCredentialRepository;

/**
 * Refresh-token rotation with reuse detection. The presented token is revoked atomically and replaced; a token that
 * is already revoked (a copy being replayed, or a concurrent use) revokes the whole session. The session also ends
 * when the user or its tenant is no longer active. Every failure is the same 401.
 */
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
    public AuthenticationResult refresh(String refreshTokenSecret, String requestedAudience) {
        String audience = requestedAudience == null || requestedAudience.isBlank()
                ? tokenGenerator.defaultAudience() : requestedAudience;
        if (!tokenGenerator.isUserAudience(audience)) {
            throw new IllegalArgumentException("Unsupported audience");
        }
        if (refreshTokenSecret == null || refreshTokenSecret.isBlank()) {
            throw new InvalidCredentialsException("Refresh token is missing");
        }

        RefreshToken current = refreshTokenRepository.findByHash(OpaqueToken.hash(refreshTokenSecret))
                .orElseThrow(() -> new InvalidCredentialsException("Invalid refresh token"));

        if (current.isRevoked()) {
            refreshTokenRepository.revokeFamily(current.getFamilyId());
            throw new InvalidCredentialsException("Invalid refresh token");
        }
        if (current.isExpired()) {
            refreshTokenRepository.revokeFamily(current.getFamilyId());
            throw new InvalidCredentialsException("Refresh token expired");
        }

        UserAccount user = userCredentialRepository.findActiveById(current.getUserId())
                .filter(u -> u.getTenantId().equals(current.getTenantId()))
                .orElse(null);
        if (user == null) {
            refreshTokenRepository.revokeFamily(current.getFamilyId());
            throw new InvalidCredentialsException("Invalid refresh token");
        }

        RefreshToken.Issued next = RefreshToken.issueInFamily(user.getId(), user.getTenantId(), current.getFamilyId(),
                Instant.now().plus(LoginUseCaseImpl.REFRESH_TOKEN_LIFETIME));
        if (!refreshTokenRepository.revokeIfActive(current.getId(), next.hash())) {
            // Someone else used this token at the same moment: treat it as reuse.
            refreshTokenRepository.revokeFamily(current.getFamilyId());
            throw new InvalidCredentialsException("Invalid refresh token");
        }
        refreshTokenRepository.save(next.token(), next.hash());

        IssuedAccessToken accessToken = tokenGenerator.generateAccessToken(user, audience, current.getFamilyId());
        return new AuthenticationResult(accessToken, next.secret(), next.token().getExpiresAt());
    }
}
