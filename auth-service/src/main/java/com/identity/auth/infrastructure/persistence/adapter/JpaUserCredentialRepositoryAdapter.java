package com.identity.auth.infrastructure.persistence.adapter;

import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

@Component
public class JpaUserCredentialRepositoryAdapter implements UserCredentialRepository {

    private final SpringDataUserCredentialRepository repository;

    public JpaUserCredentialRepositoryAdapter(SpringDataUserCredentialRepository repository) {
        this.repository = repository;
    }

    @Override
    public Optional<UserAccount> findByUsername(String username) {
        return repository.findByUsername(username)
                .filter(u -> !u.isDeleted() && u.isEnabled() && !u.isLocked())
                .map(this::toDomain);
    }

    @Override
    public boolean existsByUsername(String username) {
        return repository.existsByUsername(username);
    }

    @Override
    public boolean existsByEmail(String email) {
        return repository.existsByEmail(email);
    }

    @Override
    public void save(UserAccount userAccount) {
        repository.save(toEntity(userAccount));
    }

    private UserAccount toDomain(UserAccountEntity entity) {
        return new UserAccount(
                entity.getUsername(),
                entity.getPasswordHash(),
                entity.getPrimaryRoleCode(),
                entity.getEmail(),
                entity.getTenantId(),
                entity.getAggregatePermissions()
        );
    }

    private UserAccountEntity toEntity(UserAccount domain) {
        if (domain.getTenantId() == null || domain.getTenantId().isBlank()) {
            throw new IllegalArgumentException("Tenant ID is required");
        }
        return new UserAccountEntity(
                UUID.randomUUID().toString(),
                domain.getTenantId(),
                domain.getUsername(),
                domain.getEmail() != null ? domain.getEmail() : domain.getUsername() + "@domain.com",
                domain.getPasswordHash()
        );
    }
}
