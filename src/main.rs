#![cfg_attr(not(test), windows_subsystem = "windows")]

use codex_switcher::core::{
    compute_effective_quota, create_desktop_shortcuts, VaultManager,
};
use codex_switcher::server::run_gui_server;
use serde_json::json;
use std::env;
use std::path::PathBuf;

fn attach_parent_console() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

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

fn current_bin_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn print_usage() {
    println!(
        "Codex-Switcher.exe (Rust Native)
Khong co tham so: Mo giao dien quan ly Codex Switcher.

Tuy chon CLI:
  --import-current           Nhap tai khoan dang dung trong ~/.codex/auth.json & do quota
  --status                   Xem danh sach pool & han muc 5h/Tuan
  --json                     Xuat --status dang JSON
  --refresh                  Do lai quota tuan tu cho tat ca tai khoan
  --rotate-next              Doi sang tai khoan du phong tot nhat
  --mark-5h-hit              Danh dau acc hien tai vua cham limit 5h khi doi
  --switch <SLOT_ID>         Doi thang sang slot_id chi dinh
  --no-restart               Khong dong/mo lai OpenAI Codex Desktop khi doi
  --create-desktop-shortcuts Tao 2 shortcut ngoai Desktop
  -h, --help                 Hien thi huong dan"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        let vault = match VaultManager::new(None, None, true) {
            Ok(v) => v,
            Err(err) => {
                show_error_box("Codex Switcher", &err);
                std::process::exit(1);
            }
        };
        if let Err(err) = run_gui_server(vault, current_bin_dir()) {
            show_error_box("Codex Switcher", &err);
            std::process::exit(1);
        }
        return;
    }

    attach_parent_console();

    let mut import_current = false;
    let mut status = false;
    let mut as_json = false;
    let mut rotate_next = false;
    let mut mark_5h_hit = false;
    let mut refresh = false;
    let mut no_restart = false;
    let mut create_shortcuts = false;
    let mut switch_slot: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--import-current" => import_current = true,
            "--status" => status = true,
            "--json" => as_json = true,
            "--rotate-next" => rotate_next = true,
            "--mark-5h-hit" => mark_5h_hit = true,
            "--refresh" => refresh = true,
            "--no-restart" => no_restart = true,
            "--create-desktop-shortcuts" => create_shortcuts = true,
            "--switch" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Thiếu <SLOT_ID> sau --switch");
                    std::process::exit(1);
                }
                switch_slot = Some(args[i].clone());
            }
            other => {
                eprintln!("Tham số không hợp lệ: {other}");
                print_usage();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let vault = match VaultManager::new(None, None, true) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Lỗi khởi tạo vault: {err}");
            std::process::exit(1);
        }
    };

    if import_current {
        match vault.sync_current_auth_to_vault(true) {
            Ok(Some(mut rec)) => {
                match vault.probe_account_via_app_server(&rec.slot_id, 15) {
                    Ok(updated) => {
                        rec = updated;
                        let eff = compute_effective_quota(&rec, None);
                        println!(
                            "Đã nhập & đồng bộ: {} ({}) | {} | 5h: {}% | Tuần: {}%",
                            rec.label,
                            rec.email,
                            rec.plan_type,
                            eff.effective_5h.map_or("?".into(), |v| format!("{v:.0}")),
                            eff.effective_7d.map_or("?".into(), |v| format!("{v:.0}")),
                        );
                    }
                    Err(err) => {
                        eprintln!("Đã nhập {} (lưu ý probe quota: {err})", rec.email);
                    }
                }
            }
            Ok(None) => {
                eprintln!("Không tìm thấy ~/.codex/auth.json để nhập kho.");
                std::process::exit(1);
            }
            Err(err) => {
                eprintln!("Lỗi nhập tài khoản hiện tại: {err}");
                std::process::exit(1);
            }
        }
    }

    if refresh {
        let errs = vault.refresh_all_accounts(1800, |idx, total, name| {
            println!("Đang kiểm tra ({idx}/{total}): {name}...");
        });
        for (sid, err) in errs {
            eprintln!("[WARN] {sid}: {err}");
        }
    }

    if rotate_next {
        match vault.rotate_to_best_account(mark_5h_hit, !no_restart) {
            Ok((rec, reason)) => {
                println!("Đã chuyển sang {} ({reason})", rec.email);
            }
            Err(err) => {
                eprintln!("Không thể đổi acc: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(slot_id) = switch_slot {
        match vault.switch_to_account(&slot_id, mark_5h_hit, !no_restart) {
            Ok(rec) => println!("Đã chuyển sang {}", rec.email),
            Err(err) => {
                eprintln!("Lỗi chuyển acc: {err}");
                std::process::exit(1);
            }
        }
    }

    if create_shortcuts {
        match create_desktop_shortcuts(&current_bin_dir()) {
            Ok(paths) => {
                for p in paths {
                    println!("Đã tạo shortcut: {p}");
                }
            }
            Err(err) => {
                eprintln!("Lỗi tạo shortcut: {err}");
                std::process::exit(1);
            }
        }
    }

    if status {
        let live_slot = vault
            .get_live_owner_slot_id()
            .unwrap_or_else(|| vault.load_state().active_slot_id);
        let accounts = vault.list_accounts();
        let (best_next, next_reason) =
            vault.select_best_next_account(Some(live_slot.as_str()), None);
        let best_id = best_next.as_ref().map(|b| b.slot_id.clone());

        if as_json {
            let acc_json: Vec<_> = accounts
                .iter()
                .map(|acc| {
                    let eff = compute_effective_quota(acc, None);
                    json!({
                        "slot_id": acc.slot_id,
                        "active": acc.slot_id == live_slot,
                        "label": acc.label,
                        "email": acc.email,
                        "plan_type": acc.plan_type,
                        "workspace_name": acc.workspace_name,
                        "status_code": eff.status_code,
                        "status_text": eff.status_text,
                        "eligible": eff.eligible,
                        "effective_5h_used_percent": eff.effective_5h,
                        "countdown_5h": eff.countdown_5h,
                        "effective_7d_used_percent": eff.effective_7d,
                        "countdown_7d": eff.countdown_7d,
                    })
                })
                .collect();
            let out = json!({
                "vault_dir": vault.vault_dir,
                "active_slot_id": live_slot,
                "recommended_next_slot_id": best_id,
                "recommended_next_reason": next_reason,
                "accounts": acc_json,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        } else {
            println!(
                "Vault: {} | Active: {}",
                vault.vault_dir.display(),
                if live_slot.is_empty() { "(none)" } else { &live_slot }
            );
            for acc in &accounts {
                let eff = compute_effective_quota(acc, None);
                let tag = if acc.slot_id == live_slot {
                    "[ACTIVE]"
                } else if best_id.as_deref() == Some(acc.slot_id.as_str()) {
                    "[NEXT]  "
                } else {
                    "        "
                };
                let p5 = eff
                    .effective_5h
                    .map_or("?".to_string(), |v| format!("{v:.0}%"));
                let p7 = eff
                    .effective_7d
                    .map_or("?".to_string(), |v| format!("{v:.0}%"));
                println!(
                    "{tag} {} ({}) [{}] -> {} | 5h: {} ({}) | Tuần: {} ({})",
                    acc.label,
                    acc.email,
                    acc.plan_type,
                    eff.status_text,
                    p5,
                    eff.countdown_5h,
                    p7,
                    eff.countdown_7d
                );
            }
        }
    }
}
