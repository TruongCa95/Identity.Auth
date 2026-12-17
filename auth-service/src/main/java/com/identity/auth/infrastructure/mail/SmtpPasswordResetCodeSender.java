package com.identity.auth.infrastructure.mail;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;

import com.identity.auth.domain.port.out.PasswordResetCodeSender;

/**
 * Sends the password-reset code by SMTP (spring.mail.*), on a background thread so the HTTP answer never waits for the
 * mail server. When no mail server is configured it logs a warning and sends nothing (the code is never logged).
 */
public class SmtpPasswordResetCodeSender implements PasswordResetCodeSender, DisposableBean {

    private static final Logger log = LoggerFactory.getLogger(SmtpPasswordResetCodeSender.class);

    private final JavaMailSender mailSender;
    private final String from;
    private final String appName;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    /** @param mailSender null when spring.mail.host is not set. */
    public SmtpPasswordResetCodeSender(JavaMailSender mailSender, String from, String appName) {
        this.mailSender = mailSender;
        this.from = from;
        this.appName = appName;
    }

    @Override
    public void send(String email, String username, String code, int expiresInMinutes) {
        if (mailSender == null || from == null || from.isBlank()) {
            log.warn("Password reset requested but no mail server is configured (MAIL_HOST / MAIL_FROM); the code was not sent.");
            return;
        }
        executor.execute(() -> {
            try {
                var message = mailSender.createMimeMessage();
                var helper = new MimeMessageHelper(message, true, StandardCharsets.UTF_8.name());
                helper.setFrom(from);
                helper.setTo(email);
                helper.setSubject("[" + appName + "] Mã xác nhận đặt lại mật khẩu");
                helper.setText(plainText(username, code, expiresInMinutes), html(username, code, expiresInMinutes));
                mailSender.send(message);
            } catch (Exception e) {
                // The address is the user's own; the code itself never goes to the log.
                log.error("Could not send the password reset code for user {}: {}", username, e.getMessage());
            }
        });
    }

    static String plainText(String username, String code, int minutes) {
        return "Xin chào " + username + ",\n\n"
                + "Mã xác nhận đặt lại mật khẩu của bạn là: " + code + "\n"
                + "Mã có hiệu lực trong " + minutes + " phút và chỉ dùng được một lần.\n\n"
                + "Nếu bạn không yêu cầu đặt lại mật khẩu, hãy bỏ qua email này; mật khẩu của bạn không thay đổi.\n";
    }

    static String html(String username, String code, int minutes) {
        return "<div style=\"font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2937\">"
                + "<p>Xin chào <b>" + escape(username) + "</b>,</p>"
                + "<p>Mã xác nhận đặt lại mật khẩu của bạn là:</p>"
                + "<p style=\"font-size:28px;font-weight:700;letter-spacing:6px;color:#4f46e5\">" + escape(code) + "</p>"
                + "<p>Mã có hiệu lực trong <b>" + minutes + " phút</b> và chỉ dùng được một lần.</p>"
                + "<p style=\"color:#6b7280\">Nếu bạn không yêu cầu đặt lại mật khẩu, hãy bỏ qua email này; mật khẩu của bạn không thay đổi.</p>"
                + "</div>";
    }

    private static String escape(String value) {
        return value == null ? "" : value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    @Override
    public void destroy() {
        executor.close();
    }
}
