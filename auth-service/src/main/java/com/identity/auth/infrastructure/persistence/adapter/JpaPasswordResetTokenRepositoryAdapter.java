package com.identity.auth.infrastructure.persistence.adapter;

import java.time.Instant;
import java.util.Optional;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.entity.PasswordResetTokenEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;

@Component
public class JpaPasswordResetTokenRepositoryAdapter implements PasswordResetTokenRepository {

    private final SpringDataPasswordResetTokenRepository repository;

    public JpaPasswordResetTokenRepositoryAdapter(SpringDataPasswordResetTokenRepository repository) {
        this.repository = repository;
    }

    @Override
    @Transactional
    public void save(PasswordResetToken token) {
        repository.save(new PasswordResetTokenEntity(token.getId(), token.getUserId(), token.getOtpHash(),
                token.getExpiresAt()));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<PasswordResetToken> findLatestActiveByUserId(String userId) {
        return repository.findLatestActiveByUserId(userId, Instant.now())
                .map(entity -> new PasswordResetToken(entity.getId(), entity.getUserId(), entity.getOtpHash(),
                        entity.getExpiresAt(), entity.isUsed(), entity.getCreatedAt()));
    }

    @Override
    @Transactional
    public void markAsUsed(String id) {
        repository.findById(id).ifPresent(entity -> {
            entity.setUsed(true);
            repository.save(entity);
        });
    }
}
