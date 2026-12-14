package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;

public interface ChangePasswordUseCase {
    ApiResponse<Void> changePassword(String currentUsername, String currentPassword, String newPassword);
}
