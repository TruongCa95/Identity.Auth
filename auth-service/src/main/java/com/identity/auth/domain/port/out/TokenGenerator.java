package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.UserAccount;

/** Issues user access tokens. Each token is for exactly one audience (D5). */
public interface TokenGenerator {

    /** A signed access token and its lifetime in seconds. */
    record IssuedAccessToken(String value, String audience, long expiresInSeconds) {
    }

    /** The audience issued when the caller does not ask for one: the business API. */
    String defaultAudience();

    /** Whether a browser session may obtain a token for this audience. */
    boolean isUserAudience(String audience);

    IssuedAccessToken generateAccessToken(UserAccount user, String audience, String sessionId);
}
