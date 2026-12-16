package com.identity.auth.domain;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import com.identity.auth.domain.model.PasswordPolicy;

class PasswordPolicyTest {

    @Test
    void acceptsAReasonablePassword() {
        assertThatCode(() -> PasswordPolicy.requireValid("Kx-river-42", "alice")).doesNotThrowAnyException();
        assertThatCode(() -> PasswordPolicy.requireValid("mật khẩu 2026", null)).doesNotThrowAnyException();
    }

    @Test
    void refusesEmptyShortAndOverlongPasswords() {
        assertThatThrownBy(() -> PasswordPolicy.requireValid(null, "a")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PasswordPolicy.requireValid("   ", "a")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PasswordPolicy.requireValid("ab12", "a")).hasMessageContaining("8");
        // 73 bytes: BCrypt would silently ignore the end.
        assertThatThrownBy(() -> PasswordPolicy.requireValid("a1" + "x".repeat(71), "a")).hasMessageContaining("72");
    }

    @Test
    void needsLettersAndDigits() {
        assertThatThrownBy(() -> PasswordPolicy.requireValid("onlyletters", "a")).hasMessageContaining("chữ và số");
        assertThatThrownBy(() -> PasswordPolicy.requireValid("1234567890123", "a")).hasMessageContaining("chữ và số");
    }

    @Test
    void refusesTheUsernameAndCommonPasswords() {
        assertThatThrownBy(() -> PasswordPolicy.requireValid("Carol-new-3!", "carol")).hasMessageContaining("tên đăng nhập");
        assertThatThrownBy(() -> PasswordPolicy.requireValid("Password123", "bob")).hasMessageContaining("phổ biến");
    }
}
