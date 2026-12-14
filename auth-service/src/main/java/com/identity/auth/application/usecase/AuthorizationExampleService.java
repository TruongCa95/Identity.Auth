package com.identity.auth.application.usecase;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

@Service
public class AuthorizationExampleService {

    // @PreAuthorize("hasAuthority('ROLE_ADMIN')")
    public String adminOnly() {
        return "Admin access granted";
    }

    // @PreAuthorize("hasAuthority('ROLE_USER')")
    public String userOnly() {
        return "User access granted";
    }

    // @PreAuthorize("hasAuthority('PERMISSION_READ_USERS')")
    public String readUsers() {
        return "Can read users";
    }

    // @PreAuthorize("hasAnyAuthority('ROLE_ADMIN','ROLE_MANAGER')")
    public String managerOrAdmin() {
        return "Manager or admin access";
    }
}
