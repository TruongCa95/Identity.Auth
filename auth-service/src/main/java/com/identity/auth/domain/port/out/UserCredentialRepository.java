package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.UserAccount;

import java.util.Optional;

public interface UserCredentialRepository {
    Optional<UserAccount> findByUsername(String username);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);

    boolean existsByUsernameAndEmail(String username, String email);

    void save(UserAccount userAccount);

    void updatePassword(String username, String newPasswordHash);
}
