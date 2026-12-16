package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.AuthenticationResult;

public interface RefreshTokenUseCase {
    /** Rotates the refresh token and issues an access token for {@code audience} (null = the default). */
    AuthenticationResult refresh(String refreshTokenSecret, String audience);
}
