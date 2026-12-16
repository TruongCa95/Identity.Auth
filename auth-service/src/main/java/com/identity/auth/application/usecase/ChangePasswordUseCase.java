package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;

public interface ChangePasswordUseCase {
    /**
     * Changes the password of the user {@code userId} (the access token's subject) and ends every other session of
     * the user; the session {@code sessionId} making the change stays signed in.
     */
    ApiResponse<Void> changePassword(String userId, String sessionId, String currentPassword, String newPassword);
}
