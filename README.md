# Codex Desktop Switcher (Rust Native)

Công cụ viết bằng **Rust native** giúp quản lý pool nhiều tài khoản **OpenAI Codex Desktop** trên Windows: đăng nhập `N` tài khoản **1 lần duy nhất**, theo dõi trực quan **Hạn mức 5h** & **Hạn mức Tuần (7 ngày)** theo thời gian thực, và đổi acc trong **1 click** có đồng bộ `refresh_token` 2 chiều.

## Hai file chạy chính
- **`Codex-Switcher.exe`** — Mở giao diện quản lý hiện đại (chạy không cần cài Python, không hiện cửa sổ CMD). Hỗ trợ đầy đủ tham số CLI khi chạy trong terminal.
- **`Codex-1Click-Next.exe`** — Nút bấm **1-Click** độc lập (có thể ghim thẳng lên Taskbar hoặc Desktop): tự đánh dấu acc đang dùng vừa chạm limit 5h, lưu `auth.json` 2 chiều, chọn acc dự phòng còn nhiều quota nhất và mở lại **OpenAI Codex Desktop**.

## Tính năng chính
- **Đồng bộ 2 chiều an toàn:** Lưu `auth.json` mới nhất về kho `%LOCALAPPDATA%\CodexSwitcher` (khóa ACL NTFS cho user hiện tại) trước khi nạp acc mới.
- **Đo hạn mức 5h & Tuần thật:** Đọc trực tiếp từ `codex.exe app-server` (`account/rateLimits/read`) kết hợp cập nhật thụ động từ log phiên cục bộ `~/.codex/sessions/**/*.jsonl`.
- **Đóng êm app chuẩn Windows:** Chỉ đóng tiến trình người dùng (`SessionId != 0`), không đụng vào service `CodexSandboxService.OpenAI.Codex`.
- **Đăng nhập tách biệt:** Nút **+ Thêm Tài Khoản** gọi `codex.exe login` trong thư mục tạm riêng, không ngắt phiên Codex đang làm việc.

## Lệnh CLI & Build từ mã nguồn
```powershell
cargo test
cargo build --release

.\Codex-Switcher.exe --import-current --status
.\Codex-Switcher.exe --refresh
.\Codex-Switcher.exe --rotate-next --mark-5h-hit
.\Codex-Switcher.exe --create-desktop-shortcuts
```
