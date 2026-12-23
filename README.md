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

## Quy tắc chung (giống Core.Platform và timesheet-management)

- **Không ghi cứng dữ liệu nghiệp vụ.** Danh mục và thiết lập (trung tâm, role, loại, ...) là dữ liệu: lưu trong DB theo từng tenant, quản lý trên màn hình, đọc qua API. Không tạo sẵn từ code, không viết logic phụ thuộc vào mã hay tên của một mục cụ thể. Chỉ ghi cứng những gì các service phải thống nhất với nhau: mã quyền và mã module của catalog, đường dẫn và tên trường API, scope OAuth, tên claim trong token, giá trị enum thuộc hợp đồng API hoặc máy trạng thái, và role hệ thống `ADMIN` / `SYSTEM_ADMIN`. Dữ liệu khởi đầu (nếu cần) là script SQL chạy lại được, không bắt buộc.
- **Text và message để trong class hằng số.** Text người dùng nhìn thấy (message lỗi trả cho client, tiêu đề và nội dung email) không viết thẳng trong service, controller, entity; chúng là hằng số trong class message cạnh feature (ví dụ `CenterMessages.java`), có placeholder dùng `String.format`. Log kỹ thuật (tiếng Anh) để tại chỗ.
- **Truy cập DB qua Hibernate/JPA** (repository, hoặc JPQL qua `EntityManager`); không dùng `JdbcTemplate` trong code ứng dụng (test được dùng để dựng dữ liệu). Chỉ dùng SQL thuần khi JPQL thật sự không làm được, kèm comment giải thích.
- Code mới và code đang sửa phải theo; chỗ cũ được sửa khi động tới. Hướng dẫn cho AI: `CLAUDE.md`.
