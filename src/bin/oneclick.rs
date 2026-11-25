#![cfg_attr(not(test), windows_subsystem = "windows")]

use codex_switcher::core::VaultManager;

fn show_error_box(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let msg_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                msg_w.as_ptr(),
                title_w.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("[ERROR] {title}: {message}");
    }
}

fn main() {
    let vault = match VaultManager::new(None, None, true) {
        Ok(v) => v,
        Err(err) => {
            show_error_box("Codex 1-Click Đổi Acc", &err);
            std::process::exit(1);
        }
    };

    if let Err(err) = vault.rotate_to_best_account(true, true) {
        show_error_box("Codex 1-Click — Không thể đổi acc", &err);
        std::process::exit(1);
    }
}
