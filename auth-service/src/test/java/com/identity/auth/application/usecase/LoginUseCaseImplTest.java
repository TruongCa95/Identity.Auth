package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LoginUseCaseImplTest {

    @Test
    void loginWithValidCredentialsReturnsAccessToken() {
        UserCredentialRepository repository = mock(UserCredentialRepository.class);
        PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder());
        TokenGenerator tokenGenerator = new StubTokenGenerator();
        RefreshTokenRepository refreshTokenRepository = mock(RefreshTokenRepository.class);

        UserAccount stubUser = new UserAccount(
                "admin",
                new BCryptPasswordEncoder().encode("password123"),
                "ADMIN",
                "admin@acme.com",
                "tenant-acme-uuid-0001",
                Set.of("timesheet:read")
        );
        when(repository.findByUsername("admin")).thenReturn(Optional.of(stubUser));

        LoginUseCaseImpl useCase = new LoginUseCaseImpl(repository, passwordEncoder, tokenGenerator, refreshTokenRepository);

        var response = useCase.login(new LoginRequest("admin", "password123"));

        assertEquals("stub-token", response.getAccessToken());
        assertEquals("Bearer", response.getTokenType());
        assertNotNull(response.getRefreshToken());
    }

    @Test
    void loginWithInvalidPasswordThrowsException() {
        UserCredentialRepository repository = mock(UserCredentialRepository.class);
        PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder());
        TokenGenerator tokenGenerator = new StubTokenGenerator();
        RefreshTokenRepository refreshTokenRepository = mock(RefreshTokenRepository.class);

        UserAccount stubUser = new UserAccount(
                "admin",
                new BCryptPasswordEncoder().encode("password123"),
                "ADMIN",
                "admin@acme.com",
                "tenant-acme-uuid-0001",
                Set.of("timesheet:read")
        );
        when(repository.findByUsername("admin")).thenReturn(Optional.of(stubUser));

        LoginUseCaseImpl useCase = new LoginUseCaseImpl(repository, passwordEncoder, tokenGenerator, refreshTokenRepository);

        assertThrows(InvalidCredentialsException.class,
                () -> useCase.login(new LoginRequest("admin", "wrong-password")));
    }

    private static class StubTokenGenerator implements TokenGenerator {
        @Override
        public String generateAccessToken(UserAccount userAccount) {
            return "stub-token";
        }
    }
}
