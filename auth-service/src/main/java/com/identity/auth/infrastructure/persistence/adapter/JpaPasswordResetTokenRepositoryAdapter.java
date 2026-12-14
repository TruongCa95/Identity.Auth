package com.identity.auth.infrastructure.persistence.adapter;

import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.entity.PasswordResetTokenEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPasswordResetTokenRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;

@Component
public class JpaPasswordResetTokenRepositoryAdapter implements PasswordResetTokenRepository {

    private final SpringDataPasswordResetTokenRepository repository;
    private final SpringDataUserCredentialRepository userRepository;

    public JpaPasswordResetTokenRepositoryAdapter(
            SpringDataPasswordResetTokenRepository repository,
            SpringDataUserCredentialRepository userRepository) {
        this.repository = repository;
        this.userRepository = userRepository;
    }

    @Override
    public void save(PasswordResetToken token) {
        String userId = userRepository.findByUsername(token.getUsername())
                .map(UserAccountEntity::getId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + token.getUsername()));

        PasswordResetTokenEntity entity = new PasswordResetTokenEntity(
                token.getId(),
                userId,
                token.getOtpHash(),
                token.getExpiresAt()
        );
        repository.save(entity);
    }

    @Override
    public Optional<PasswordResetToken> findLatestActiveByUsername(String username) {
        return userRepository.findByUsername(username)
                .flatMap(user -> repository.findLatestActiveByUserId(user.getId(), Instant.now())
                        .map(entity -> toDomain(entity, user.getUsername())));
    }

    @Override
    @Transactional
    public void markAsUsed(String id) {
        repository.findById(id).ifPresent(entity -> {
            entity.setUsed(true);
            repository.save(entity);
        });
    }

    private PasswordResetToken toDomain(PasswordResetTokenEntity entity, String username) {
        return new PasswordResetToken(
                entity.getId(),
                username,
                entity.getOtpHash(),
                entity.getExpiresAt(),
                entity.isUsed(),
                entity.getCreatedAt()
        );
    }
}
