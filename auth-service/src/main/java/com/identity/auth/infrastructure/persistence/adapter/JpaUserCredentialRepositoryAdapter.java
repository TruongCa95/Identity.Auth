package com.identity.auth.infrastructure.persistence.adapter;

import java.util.Optional;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;

@Component
public class JpaUserCredentialRepositoryAdapter implements UserCredentialRepository {

    private final SpringDataUserCredentialRepository repository;
    private final SpringDataTenantRepository tenantRepository;

    public JpaUserCredentialRepositoryAdapter(SpringDataUserCredentialRepository repository,
                                              SpringDataTenantRepository tenantRepository) {
        this.repository = repository;
        this.tenantRepository = tenantRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserAccount> findActiveByTenantAndUsername(String tenantId, String username) {
        if (tenantId == null || tenantId.isBlank() || username == null || username.isBlank()) {
            return Optional.empty();
        }
        return repository.findByTenantIdAndUsername(tenantId, username).filter(this::isActive).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserAccount> findActiveById(String userId) {
        if (userId == null || userId.isBlank()) {
            return Optional.empty();
        }
        return repository.findById(userId).filter(this::isActive).map(this::toDomain);
    }

    @Override
    @Transactional
    public void updatePassword(String userId, String newPasswordHash) {
        UserAccountEntity user = repository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        user.setPasswordHash(newPasswordHash);
        repository.save(user);
    }

    private boolean isActive(UserAccountEntity user) {
        return !user.isDeleted() && user.isEnabled() && !user.isLocked()
                && tenantRepository.findById(user.getTenantId()).map(t -> t.isActive()).orElse(false);
    }

    private UserAccount toDomain(UserAccountEntity entity) {
        return new UserAccount(entity.getId(), entity.getUsername(), entity.getPasswordHash(), entity.getEmail(),
                entity.getTenantId());
    }
}
