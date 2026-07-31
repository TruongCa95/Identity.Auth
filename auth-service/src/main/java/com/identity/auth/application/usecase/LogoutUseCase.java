package com.identity.auth.application.usecase;

public interface LogoutUseCase {
    void logout(String refreshTokenValue);
}
