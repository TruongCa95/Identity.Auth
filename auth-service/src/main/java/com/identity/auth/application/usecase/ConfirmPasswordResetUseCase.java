package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.ConfirmResetPasswordRequest;

public interface ConfirmPasswordResetUseCase {
    ApiResponse<Void> confirmReset(ConfirmResetPasswordRequest request);
}
