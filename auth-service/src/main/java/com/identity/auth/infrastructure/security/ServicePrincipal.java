package com.identity.auth.infrastructure.security;

import java.security.Principal;
import java.util.Set;

/** A calling service, as proven by a validated service token ({@code client_credentials}). It has no tenant. */
public record ServicePrincipal(String clientId, Set<String> scopes) implements Principal {

    public ServicePrincipal {
        scopes = Set.copyOf(scopes);
    }

    @Override
    public String getName() {
        return clientId;
    }

    public boolean hasScope(String scope) {
        return scopes.contains(scope);
    }

    @Override
    public String toString() {
        return clientId;
    }
}
