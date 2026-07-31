package com.identity.auth.application.usecase;

import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.port.out.RefreshTokenRepository;

public class LogoutUseCaseImpl implements LogoutUseCase {

    private final RefreshTokenRepository refreshTokenRepository;

    public LogoutUseCaseImpl(RefreshTokenRepository refreshTokenRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public void logout(String refreshTokenValue) {
        if (refreshTokenValue != null && !refreshTokenValue.isBlank()) {
            refreshTokenRepository.findByToken(refreshTokenValue).ifPresent(token -> {
                token.setStatus(RefreshToken.TokenStatus.REVOKED);
                refreshTokenRepository.save(token);
            });
        }
    }
}
