package com.identity.auth.application.usecase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import com.identity.auth.application.dto.ResetPasswordRequest;
import com.identity.auth.domain.model.PasswordResetToken;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetCodeSender;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;

class RequestPasswordResetUseCaseImplTest {

    private static final String TENANT = "tenant-acme";

    private final UserCredentialRepository users = mock(UserCredentialRepository.class);
    private final PasswordResetTokenRepository tokens = mock(PasswordResetTokenRepository.class);
    private final PasswordResetCodeSender sender = mock(PasswordResetCodeSender.class);
    private final PasswordEncoderPort encoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder(4));

    private RequestPasswordResetUseCaseImpl useCase(boolean exposeOtp) {
        return new RequestPasswordResetUseCaseImpl(users, tokens, encoder, sender, exposeOtp);
    }

    private static ResetPasswordRequest request(String email) {
        var r = new ResetPasswordRequest();
        r.setTenantId(TENANT);
        r.setUsername("an");
        r.setEmail(email);
        return r;
    }

    @Test
    void theCodeIsEmailedToTheAccountsOwnAddressAndNotReturned() {
        when(users.findActiveByTenantAndUsername(TENANT, "an"))
                .thenReturn(Optional.of(new UserAccount("u1", "an", "hash", "An@Example.com", TENANT)));

        var response = useCase(false).requestReset(request(" an@example.com "));

        var code = ArgumentCaptor.forClass(String.class);
        verify(sender).send(eq("An@Example.com"), eq("an"), code.capture(), eq(5));
        assertThat(code.getValue()).matches("\\d{6}");
        // The stored code is a hash of the emailed one.
        var saved = ArgumentCaptor.forClass(PasswordResetToken.class);
        verify(tokens).save(saved.capture());
        assertThat(encoder.matches(code.getValue(), saved.getValue().getOtpHash())).isTrue();
        assertThat(response.getData()).isEmpty();
    }

    @Test
    void nothingIsSentWhenTheEmailDoesNotMatchAndTheAnswerIsTheSame() {
        when(users.findActiveByTenantAndUsername(TENANT, "an"))
                .thenReturn(Optional.of(new UserAccount("u1", "an", "hash", "an@example.com", TENANT)));

        var response = useCase(false).requestReset(request("someone-else@example.com"));

        verify(sender, never()).send(anyString(), anyString(), anyString(), anyInt());
        verify(tokens, never()).save(any());
        assertThat(response.getMessage()).isEqualTo(RequestPasswordResetUseCaseImpl.GENERIC_MESSAGE);
    }

    @Test
    void anUnknownAccountGetsTheSameAnswerAndNoMail() {
        when(users.findActiveByTenantAndUsername(TENANT, "an")).thenReturn(Optional.empty());

        var response = useCase(false).requestReset(request("an@example.com"));

        verify(sender, never()).send(anyString(), anyString(), anyString(), anyInt());
        assertThat(response.getMessage()).isEqualTo(RequestPasswordResetUseCaseImpl.GENERIC_MESSAGE);
    }
}
