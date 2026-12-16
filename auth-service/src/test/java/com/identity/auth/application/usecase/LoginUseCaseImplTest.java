package com.identity.auth.application.usecase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import com.identity.auth.application.dto.LoginRequest;
import com.identity.auth.domain.exception.InvalidCredentialsException;
import com.identity.auth.domain.model.OpaqueToken;
import com.identity.auth.domain.model.RefreshToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;

class LoginUseCaseImplTest {

    private static final String TENANT = "tenant-acme";
    private static final String USER_ID = UUID.randomUUID().toString();

    private final UserCredentialRepository users = mock(UserCredentialRepository.class);
    private final RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
    private final PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder(4));
    private LoginUseCaseImpl useCase;

    @BeforeEach
    void setUp() {
        UserAccount admin = new UserAccount(USER_ID, "admin", passwordEncoder.encode("password123"),
                "admin@acme.example", TENANT);
        when(users.findActiveByTenantAndUsername(anyString(), anyString()))
                .thenAnswer(inv -> TENANT.equals(inv.getArgument(0)) && "admin".equals(inv.getArgument(1))
                        ? Optional.of(admin) : Optional.empty());
        useCase = new LoginUseCaseImpl(users, passwordEncoder, new StubTokenGenerator(), refreshTokens);
    }

    @Test
    void validCredentialsIssueABusinessTokenAndANewSession() {
        var result = useCase.login(new LoginRequest(TENANT, "admin", "password123", null));

        assertThat(result.getAccessToken()).isEqualTo("token:" + USER_ID + ":core-platform-api");
        assertThat(result.getAudience()).isEqualTo("core-platform-api");
        assertThat(result.getTokenType()).isEqualTo("Bearer");

        ArgumentCaptor<RefreshToken> token = ArgumentCaptor.forClass(RefreshToken.class);
        ArgumentCaptor<String> hash = ArgumentCaptor.forClass(String.class);
        verify(refreshTokens).save(token.capture(), hash.capture());
        assertThat(token.getValue().getUserId()).isEqualTo(USER_ID);
        // Only the hash is stored; the secret goes to the cookie.
        assertThat(hash.getValue()).isEqualTo(OpaqueToken.hash(result.getRefreshTokenSecret()))
                .isNotEqualTo(result.getRefreshTokenSecret());
    }

    @Test
    void anAdminAudienceCanBeRequested() {
        var result = useCase.login(new LoginRequest(TENANT, "admin", "password123", "auth-api"));
        assertThat(result.getAudience()).isEqualTo("auth-api");
    }

    @Test
    void anUnknownAudienceIsRefusedBeforeAnyCheck() {
        assertThatThrownBy(() -> useCase.login(new LoginRequest(TENANT, "admin", "password123", "auth-internal-api")))
                .isInstanceOf(IllegalArgumentException.class);
        verify(refreshTokens, never()).save(any(), anyString());
    }

    @Test
    void wrongPasswordWrongTenantAndUnknownUserFailTheSameWay() {
        assertThatThrownBy(() -> useCase.login(new LoginRequest(TENANT, "admin", "wrong", null)))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> useCase.login(new LoginRequest("other-tenant", "admin", "password123", null)))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> useCase.login(new LoginRequest(TENANT, "nobody", "password123", null)))
                .isInstanceOf(InvalidCredentialsException.class);
        verify(refreshTokens, never()).save(any(), anyString());
    }

    private static class StubTokenGenerator implements TokenGenerator {
        @Override
        public String defaultAudience() {
            return "core-platform-api";
        }

        @Override
        public boolean isUserAudience(String audience) {
            return "core-platform-api".equals(audience) || "auth-api".equals(audience);
        }

        @Override
        public IssuedAccessToken generateAccessToken(UserAccount user, String audience, String sessionId) {
            return new IssuedAccessToken("token:" + user.getId() + ":" + audience, audience, 900);
        }
    }
}
