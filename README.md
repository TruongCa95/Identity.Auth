# Identity.Auth
## Đặt lại mật khẩu: gửi mã OTP qua email

Màn hình đăng nhập → "Quên mật khẩu": người dùng nhập tenant, tên đăng nhập và email. Nếu email khớp với email đã lưu
của tài khoản, auth-service tạo mã OTP 6 số (hiệu lực 5 phút, dùng một lần) và gửi tới **email đã lưu của tài khoản**.
Câu trả lời giống nhau dù tài khoản có tồn tại hay không. Mail được gửi ở luồng nền, mã OTP không bao giờ được ghi log.

Cấu hình máy chủ mail (biến môi trường, hoặc `%USERPROFILE%/.identity-auth/application-local.yaml`; không ghi mật khẩu
vào `application.yaml`):

| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `MAIL_HOST` | Máy chủ SMTP, ví dụ `smtp.gmail.com`. Để trống thì không gửi mail (chỉ ghi cảnh báo) | trống |
| `MAIL_PORT` | Cổng SMTP | `587` |
| `MAIL_USERNAME` / `MAIL_PASSWORD` | Tài khoản SMTP (Gmail: dùng App Password) | trống |
| `MAIL_FROM` | Địa chỉ gửi, ví dụ `Timesheet <no-reply@example.com>` | trống (bắt buộc để gửi) |
| `MAIL_SMTP_AUTH` / `MAIL_STARTTLS` | Xác thực SMTP / STARTTLS | `true` / `true` |
| `MAIL_APP_NAME` | Tên hiển thị trong tiêu đề mail | `Timesheet` |
| `PASSWORD_RESET_EXPOSE_OTP` | **Chỉ cho máy dev**: trả mã OTP trong response để điền sẵn. Không bao giờ bật ở môi trường khác | `false` |
