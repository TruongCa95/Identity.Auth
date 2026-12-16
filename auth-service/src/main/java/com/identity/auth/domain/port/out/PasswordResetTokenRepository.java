package com.identity.auth.domain.port.out;

import java.util.Optional;

import com.identity.auth.domain.model.PasswordResetToken;

public interface PasswordResetTokenRepository {
    void save(PasswordResetToken token);

    Optional<PasswordResetToken> findLatestActiveByUserId(String userId);

    void markAsUsed(String id);
}
