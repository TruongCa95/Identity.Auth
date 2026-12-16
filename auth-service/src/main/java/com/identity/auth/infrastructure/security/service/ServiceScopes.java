package com.identity.auth.infrastructure.security.service;

import java.util.Set;

/** Every scope a service token can carry. A client may hold only these, and only those it is configured for. */
public final class ServiceScopes {

    /** Read a user's effective authorization context (Phase 2: /internal/authorization/...). */
    public static final String AUTHZ_CONTEXT_READ = "authz.context.read";
    /** Read authorization version stamps, to invalidate caches. */
    public static final String AUTHZ_VERSION_READ = "authz.version.read";
    /** Read user directory entries (id, username, display name). */
    public static final String DIRECTORY_READ = "directory.read";

    public static final Set<String> KNOWN = Set.of(AUTHZ_CONTEXT_READ, AUTHZ_VERSION_READ, DIRECTORY_READ);

    private ServiceScopes() {
    }
}
