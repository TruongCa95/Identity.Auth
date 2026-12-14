package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ResetPasswordRequest;

import java.util.Map;

public interface RequestPasswordResetUseCase {
    ApiResponse<Map<String, String>> requestReset(ResetPasswordRequest request);
}
