package com.identity.auth.infrastructure.persistence.adapter;

import java.time.Instant;
import java.util.Optional;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.entity.RefreshTokenEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataRefreshTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;

@Component
public class JpaRefreshTokenRepositoryAdapter implements RefreshTokenRepository {

    private final SpringDataRefreshTokenRepository repository;
    private final SpringDataUserCredentialRepository userRepository;

    public JpaRefreshTokenRepositoryAdapter(SpringDataRefreshTokenRepository repository,
                                            SpringDataUserCredentialRepository userRepository) {
        this.repository = repository;
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public void save(RefreshToken token, String tokenHash) {
        repository.save(new RefreshTokenEntity(token.getId(), token.getUserId(), tokenHash, token.getFamilyId(),
                token.getExpiresAt()));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RefreshToken> findByHash(String tokenHash) {
        return repository.findByTokenHash(tokenHash)
                .filter(entity -> !entity.isDeleted())
                .flatMap(entity -> userRepository.findById(entity.getUserId())
                        .map(user -> new RefreshToken(entity.getId(), entity.getUserId(), user.getTenantId(),
                                entity.getFamilyId(), entity.getExpiresAt(), entity.isRevoked())));
    }

    @Override
    @Transactional
    public boolean revokeIfActive(String tokenId, String replacedByHash) {
        return repository.revokeIfActive(tokenId, replacedByHash, Instant.now()) == 1;
    }

    @Override
    @Transactional
    public void revokeFamily(String familyId) {
        repository.revokeByFamilyId(familyId, Instant.now());
    }

    @Override
    @Transactional
    public void revokeAllForUser(String userId) {
        repository.revokeByUserId(userId, Instant.now());
    }

    @Override
    @Transactional
    public void revokeAllForUserExcept(String userId, String keepFamilyId) {
        repository.revokeByUserIdExceptFamily(userId, keepFamilyId, Instant.now());
    }
}
