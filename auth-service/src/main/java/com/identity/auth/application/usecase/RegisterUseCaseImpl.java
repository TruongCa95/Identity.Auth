package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.RegisterRequest;
import com.identity.auth.domain.exception.DuplicateEmailException;
import com.identity.auth.domain.exception.DuplicateUsernameException;
import com.identity.auth.domain.model.TenantContext;
import com.identity.auth.domain.model.UserAccount;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.UserCredentialRepository;

import java.util.Map;
import java.util.Set;

public class RegisterUseCaseImpl implements RegisterUseCase {
    private final UserCredentialRepository userCredentialRepository;
    private final PasswordEncoderPort passwordEncoder;

    public RegisterUseCaseImpl(UserCredentialRepository userCredentialRepository, PasswordEncoderPort passwordEncoder) {
        this.userCredentialRepository = userCredentialRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public ApiResponse<Map<String, String>> register(RegisterRequest request) {
        if (userCredentialRepository.existsByUsername(request.getUsername())) {
            throw new DuplicateUsernameException();
        }

        if (userCredentialRepository.existsByEmail(request.getEmail())) {
            throw new DuplicateEmailException();
        }

        String encodedPassword = passwordEncoder.encode(request.getPassword());
        Set<String> defaultPermissions = Set.of("timesheet:read", "timesheet:write", "student:read", "classroom:read");

        String tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Tenant ID is required");
        }

        UserAccount newUser = new UserAccount(
                request.getUsername(),
                encodedPassword,
                "USER",
                request.getEmail(),
                tenantId,
                defaultPermissions
        );

        userCredentialRepository.save(newUser);

        return ApiResponse.success("User registered successfully", Map.of("role", "USER"));
    }
}
