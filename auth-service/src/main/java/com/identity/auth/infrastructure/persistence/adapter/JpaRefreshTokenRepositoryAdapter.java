package com.identity.auth.infrastructure.persistence.adapter;

import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.entity.RefreshTokenEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Component
public class JpaRefreshTokenRepositoryAdapter implements RefreshTokenRepository {

    private final SpringDataRefreshTokenRepository repository;
    private final SpringDataUserCredentialRepository userRepository;

    public JpaRefreshTokenRepositoryAdapter(SpringDataRefreshTokenRepository repository, SpringDataUserCredentialRepository userRepository) {
        this.repository = repository;
        this.userRepository = userRepository;
    }

    @Override
    public void save(RefreshToken token) {
        repository.save(toEntity(token));
    }

    @Override
    public Optional<RefreshToken> findByToken(String token) {
        return repository.findByTokenHash(token)
                .map(this::toDomain);
    }

    @Override
    @Transactional
    public void revokeFamily(String familyId) {
        repository.revokeByFamilyId(familyId);
    }

    @Override
    @Transactional
    public void revokeAllForUser(String username) {
        repository.revokeByUserId(username);
    }

    private RefreshToken toDomain(RefreshTokenEntity entity) {
        UserAccountEntity user = userRepository.findById(entity.getUserId())
                .orElseThrow(() -> new IllegalArgumentException("User not found for ID: " + entity.getUserId()));
        return new RefreshToken(
                entity.getTokenHash(),
                user.getUsername(),
                user.getTenantId(),
                entity.getFamilyId(),
                entity.getExpiresAt(),
                entity.getStatus()
        );
    }

    private RefreshTokenEntity toEntity(RefreshToken domain) {
        String userId = userRepository.findByUsername(domain.getUsername())
                .map(UserAccountEntity::getId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + domain.getUsername()));
        return new RefreshTokenEntity(
                domain.getToken(),
                userId,
                domain.getToken(),
                domain.getFamilyId(),
                domain.getExpiryDate(),
                !domain.isActive()
        );
    }
}
