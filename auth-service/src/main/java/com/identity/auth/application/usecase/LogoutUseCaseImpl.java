package com.identity.auth.application.usecase;

import com.identity.auth.domain.model.OpaqueToken;
import com.identity.auth.domain.port.out.RefreshTokenRepository;

/** Ends the session the refresh token belongs to (every token of its family). */
public class LogoutUseCaseImpl implements LogoutUseCase {

    private final RefreshTokenRepository refreshTokenRepository;

    public LogoutUseCaseImpl(RefreshTokenRepository refreshTokenRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public void logout(String refreshTokenSecret) {
        if (refreshTokenSecret != null && !refreshTokenSecret.isBlank()) {
            refreshTokenRepository.findByHash(OpaqueToken.hash(refreshTokenSecret))
                    .ifPresent(token -> refreshTokenRepository.revokeFamily(token.getFamilyId()));
        }
    }
}
