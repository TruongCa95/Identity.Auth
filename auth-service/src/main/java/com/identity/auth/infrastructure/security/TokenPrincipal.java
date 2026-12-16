package com.identity.auth.infrastructure.security;

import java.security.Principal;

/**
 * A signed-in user, as proven by a validated user access token: its subject (the stable {@code Users.Id}), the
 * tenant it was issued for, and the username for display and logs only.
 * <p>
 * It deliberately carries no roles or permissions. Claims such as {@code role} or {@code permissions} are not
 * trusted for authorization; {@link CurrentUserAccess} looks the user's roles up in the database instead.
 */
/**
 * @param sessionId the token's {@code sid}: the refresh-token family of the sign-in session the token belongs to
 */
public record TokenPrincipal(String userId, String tenantId, String username, String sessionId) implements Principal {

    /** {@code Authentication.getName()}: the subject, i.e. the user id. Never use the username as an identity. */
    @Override
    public String getName() {
        return userId;
    }

    @Override
    public String toString() {
        return userId;
    }
}
