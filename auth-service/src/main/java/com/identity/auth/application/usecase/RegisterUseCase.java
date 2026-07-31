package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.RegisterRequest;

public interface RegisterUseCase {
    ApiResponse<java.util.Map<String, String>> register(RegisterRequest request);
}
