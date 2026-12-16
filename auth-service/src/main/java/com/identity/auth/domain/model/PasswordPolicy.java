package com.identity.auth.domain.model;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

/**
 * The one rule for every password a person sets: at sign-up by an administrator, an administrator's reset, the user's
 * own change, and the "forgot password" reset. Violations throw {@link IllegalArgumentException} with a message meant
 * for display (400).
 * <ul>
 *   <li>8 to 72 bytes: BCrypt ignores everything after 72 bytes, so a longer password would silently be weaker than
 *       it looks.</li>
 *   <li>At least one letter and one digit.</li>
 *   <li>Not the username, and does not contain it.</li>
 *   <li>Not one of the most common passwords.</li>
 * </ul>
 */
public final class PasswordPolicy {

    public static final int MIN_LENGTH = 8;
    /** BCrypt's input limit, in bytes (UTF-8). */
    public static final int MAX_BYTES = 72;

    private static final Set<String> COMMON = Set.of(
            "password", "password1", "password123", "passw0rd", "12345678", "123456789", "1234567890", "11111111",
            "00000000", "abc12345", "abcd1234", "qwerty123", "qwertyuiop", "1q2w3e4r", "1qaz2wsx", "iloveyou1",
            "admin123", "admin1234", "administrator", "welcome1", "letmein1", "matkhau1", "matkhau123", "123456aA",
            "aa123456", "a1234567", "12345678a", "zaq12wsx");

    private PasswordPolicy() {
    }

    /** Throws when {@code password} breaks the rule; {@code username} may be null when unknown. */
    public static void requireValid(String password, String username) {
        if (password == null || password.isBlank()) {
            throw new IllegalArgumentException("Vui lòng nhập mật khẩu.");
        }
        if (password.length() < MIN_LENGTH) {
            throw new IllegalArgumentException("Mật khẩu phải có ít nhất " + MIN_LENGTH + " ký tự.");
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw new IllegalArgumentException("Mật khẩu quá dài (tối đa " + MAX_BYTES + " byte).");
        }
        if (password.chars().noneMatch(Character::isLetter) || password.chars().noneMatch(Character::isDigit)) {
            throw new IllegalArgumentException("Mật khẩu phải có cả chữ và số.");
        }
        String lower = password.toLowerCase(Locale.ROOT);
        if (username != null && !username.isBlank() && lower.contains(username.trim().toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Mật khẩu không được chứa tên đăng nhập.");
        }
        if (COMMON.contains(lower)) {
            throw new IllegalArgumentException("Mật khẩu này quá phổ biến, hãy chọn mật khẩu khác.");
        }
    }
}
