package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.AuthenticationResult;

public interface RefreshTokenUseCase {
    AuthenticationResult refresh(String refreshTokenValue);
}
