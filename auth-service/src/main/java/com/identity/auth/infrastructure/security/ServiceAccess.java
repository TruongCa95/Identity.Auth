package com.identity.auth.infrastructure.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/** Scope checks for the internal API, used from {@code @PreAuthorize("@serviceAccess.hasScope('…')")}. */
@Component("serviceAccess")
public class ServiceAccess {

    /** True only for a valid service token that carries the scope. A user token never passes. */
    public boolean hasScope(String scope) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof ServicePrincipal service
                && service.hasScope(scope);
    }
}
