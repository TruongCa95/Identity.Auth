package com.identity.auth.domain.port.out;

import java.util.Optional;

import com.identity.auth.domain.model.UserAccount;

/**
 * User lookups. Every lookup is scoped: by tenant and username, or by the globally unique id. "Active" means the
 * user is not deleted, disabled or locked, and its tenant exists, is ACTIVE and is not deleted.
 */
public interface UserCredentialRepository {

    Optional<UserAccount> findActiveByTenantAndUsername(String tenantId, String username);

    Optional<UserAccount> findActiveById(String userId);

    void updatePassword(String userId, String newPasswordHash);
}
