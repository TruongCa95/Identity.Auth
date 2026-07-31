package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.RefreshToken;

import java.util.Optional;

public interface RefreshTokenRepository {
    void save(RefreshToken token);
    Optional<RefreshToken> findByToken(String token);
    void revokeFamily(String familyId);
    void revokeAllForUser(String username);
}
