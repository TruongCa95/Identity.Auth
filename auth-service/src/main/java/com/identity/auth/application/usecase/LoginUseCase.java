package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.AuthenticationResult;
import com.identity.auth.application.dto.LoginRequest;

public interface LoginUseCase {
    AuthenticationResult login(LoginRequest request);
}
