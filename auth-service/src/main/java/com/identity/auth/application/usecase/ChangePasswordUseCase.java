package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;

public interface ChangePasswordUseCase {
    /** Changes the password of the user {@code userId} (the access token's subject). */
    ApiResponse<Void> changePassword(String userId, String currentPassword, String newPassword);
}
