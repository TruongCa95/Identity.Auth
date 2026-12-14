package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.PasswordResetToken;

import java.util.Optional;

public interface PasswordResetTokenRepository {
    void save(PasswordResetToken token);
    Optional<PasswordResetToken> findLatestActiveByUsername(String username);
    void markAsUsed(String id);
}
