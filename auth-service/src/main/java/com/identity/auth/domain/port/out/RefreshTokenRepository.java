package com.identity.auth.domain.port.out;

import java.util.Optional;

import com.identity.auth.domain.model.RefreshToken;

public interface RefreshTokenRepository {

    /** Stores a newly issued token under the hash of its secret. */
    void save(RefreshToken token, String tokenHash);

    Optional<RefreshToken> findByHash(String tokenHash);

    /**
     * Revokes the token if, and only if, it is still active, recording the hash of its successor. Atomic: of two
     * concurrent refreshes with the same token, exactly one gets {@code true}.
     */
    boolean revokeIfActive(String tokenId, String replacedByHash);

    /** Revokes every token of the session. */
    void revokeFamily(String familyId);

    /** Revokes every session of the user. */
    void revokeAllForUser(String userId);

    /** Revokes every session of the user except {@code keepFamilyId} (the session making the change). */
    void revokeAllForUserExcept(String userId, String keepFamilyId);
}
