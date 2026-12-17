package com.identity.auth.domain.port.out;

/**
 * Delivers a password-reset code to the account's own email address. Implementations must not throw for delivery
 * problems and should not make the caller wait for the mail server: the reset request answers the same way, and in
 * about the same time, whether or not the account exists.
 */
public interface PasswordResetCodeSender {

    void send(String email, String username, String code, int expiresInMinutes);
}
