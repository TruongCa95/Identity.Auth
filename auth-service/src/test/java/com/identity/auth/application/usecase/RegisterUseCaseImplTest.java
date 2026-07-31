package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.RegisterRequest;
import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.domain.exception.DuplicateEmailException;
import com.identity.auth.domain.exception.DuplicateUsernameException;
import com.identity.auth.domain.model.TenantContext;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RegisterUseCaseImplTest {

    @BeforeEach
    void setUp() {
        TenantContext.setCurrentTenantId("tenant-acme-uuid-0001");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void registerWithUniqueCredentialsReturnsStandardizedResponse() {
        UserCredentialRepository repository = mock(UserCredentialRepository.class);
        PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder());

        when(repository.existsByUsername("newuser")).thenReturn(false);
        when(repository.existsByEmail("new@example.com")).thenReturn(false);

        RegisterUseCaseImpl useCase = new RegisterUseCaseImpl(repository, passwordEncoder);

        ApiResponse<Map<String, String>> response = useCase.register(new RegisterRequest("newuser", "new@example.com", "password123"));

        assertTrue(response.isSuccess());
        assertEquals("User registered successfully", response.getMessage());
        assertEquals("USER", response.getData().get("role"));
    }

    @Test
    void registerWithDuplicateUsernameThrowsException() {
        UserCredentialRepository repository = mock(UserCredentialRepository.class);
        PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder());

        when(repository.existsByUsername("admin")).thenReturn(true);

        RegisterUseCaseImpl useCase = new RegisterUseCaseImpl(repository, passwordEncoder);

        assertThrows(DuplicateUsernameException.class,
                () -> useCase.register(new RegisterRequest("admin", "another@example.com", "password123")));
    }

    @Test
    void registerWithDuplicateEmailThrowsException() {
        UserCredentialRepository repository = mock(UserCredentialRepository.class);
        PasswordEncoderPort passwordEncoder = new SpringPasswordEncoderAdapter(new BCryptPasswordEncoder());

        when(repository.existsByUsername("another")).thenReturn(false);
        when(repository.existsByEmail("admin@acme.com")).thenReturn(true);

        RegisterUseCaseImpl useCase = new RegisterUseCaseImpl(repository, passwordEncoder);

        assertThrows(DuplicateEmailException.class,
                () -> useCase.register(new RegisterRequest("another", "admin@acme.com", "password123")));
    }
}
