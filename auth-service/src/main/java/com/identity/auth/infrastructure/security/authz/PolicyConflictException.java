package com.identity.auth.infrastructure.security.authz;

/** Someone changed the tenant's authorization since the administrator loaded it (409); nothing was saved. */
public class PolicyConflictException extends RuntimeException {

    private final long currentVersion;

    public PolicyConflictException(long currentVersion) {
        super("The tenant's permissions were changed by someone else. Reload and try again.");
        this.currentVersion = currentVersion;
    }

    public long currentVersion() {
        return currentVersion;
    }
}
