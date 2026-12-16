package com.identity.auth.infrastructure.security.service;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.domain.port.out.TokenGenerator.IssuedAccessToken;
import com.identity.auth.infrastructure.persistence.entity.ServiceClientEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataServiceClientRepository;
import com.identity.auth.infrastructure.security.jwt.ServiceTokenGenerator;

/** OAuth 2.0 client credentials grant (RFC 6749 section 4.4) for service-to-service calls. */
@Service
public class ClientCredentialsService {

    /** An RFC 6749 section 5.2 error. */
    public static class OAuthError extends RuntimeException {
        private final int status;
        private final String code;

        public OAuthError(int status, String code, String description) {
            super(description);
            this.status = status;
            this.code = code;
        }

        public int getStatus() {
            return status;
        }

        public String getCode() {
            return code;
        }
    }

    public record Grant(IssuedAccessToken token, Set<String> scopes) {
    }

    private final SpringDataServiceClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;
    private final ServiceTokenGenerator tokenGenerator;
    private final String dummyHash;

    public ClientCredentialsService(SpringDataServiceClientRepository clientRepository,
                                    PasswordEncoder passwordEncoder,
                                    ServiceTokenGenerator tokenGenerator) {
        this.clientRepository = clientRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenGenerator = tokenGenerator;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Authenticates the client, then checks the grant type and the requested scopes. An unknown client, a disabled
     * one and a wrong secret are indistinguishable (and cost the same hash comparison).
     */
    @Transactional(readOnly = true)
    public Grant issue(String clientId, String clientSecret, String grantType, String scope) {
        ServiceClientEntity client = authenticate(clientId, clientSecret);
        if (grantType == null || grantType.isBlank()) {
            throw new OAuthError(400, "invalid_request", "grant_type is required");
        }
        if (!"client_credentials".equals(grantType)) {
            throw new OAuthError(400, "unsupported_grant_type", "Only client_credentials is supported");
        }
        if (scope == null || scope.isBlank()) {
            throw new OAuthError(400, "invalid_scope", "scope is required");
        }
        Set<String> requested = Arrays.stream(scope.trim().split("\\s+")).collect(Collectors.toUnmodifiableSet());
        Set<String> allowed = client.getAllowedScopes();
        if (!ServiceScopes.KNOWN.containsAll(requested) || !allowed.containsAll(requested)) {
            throw new OAuthError(400, "invalid_scope", "The requested scope is not allowed for this client");
        }
        return new Grant(tokenGenerator.generate(client.getClientId(), requested), requested);
    }

    private ServiceClientEntity authenticate(String clientId, String clientSecret) {
        Optional<ServiceClientEntity> client = clientId == null || clientId.isBlank()
                ? Optional.empty()
                : clientRepository.findByClientId(clientId);
        String secret = clientSecret == null ? "" : clientSecret;
        boolean matches = passwordEncoder.matches(secret, client.map(ServiceClientEntity::getSecretHash).orElse(dummyHash));
        if (client.isEmpty() || !matches || !client.get().isEnabled()) {
            throw new OAuthError(401, "invalid_client", "Client authentication failed");
        }
        return client.get();
    }
}
