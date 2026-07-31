package com.identity.auth.domain.port.out;

public interface PasswordEncoderPort {
    boolean matches(String rawPassword, String encodedPassword);

    String encode(String rawPassword);
}
