use crate::core::{
    compute_effective_quota, create_desktop_shortcuts, now_epoch, relay_oauth_callback_url,
    LoginSessionHandle, VaultManager, CREATE_NO_WINDOW,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RefreshProgress {
    pub running: bool,
    pub current: usize,
    pub total: usize,
    pub current_name: String,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiServerInfo {
    port: u16,
    token: String,
    pid: u32,
}

#[derive(Clone)]
pub struct ServerState {
    pub vault: VaultManager,
    pub token: String,
    pub bin_dir: PathBuf,
    pub shutdown_flag: Arc<AtomicBool>,
    pub last_heartbeat: Arc<Mutex<Instant>>,
    pub refresh_progress: Arc<Mutex<RefreshProgress>>,
    pub app_running_cache: Arc<Mutex<(Instant, bool)>>,
    pub active_login: Arc<Mutex<Option<LoginSessionHandle>>>,
}

impl ServerState {
    pub fn new(vault: VaultManager, token: String, bin_dir: PathBuf) -> Self {
        Self {
            vault,
            token,
            bin_dir,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            last_heartbeat: Arc::new(Mutex::new(Instant::now())),
            refresh_progress: Arc::new(Mutex::new(RefreshProgress::default())),
            app_running_cache: Arc::new(Mutex::new((
                Instant::now() - Duration::from_secs(10),
                false,
            ))),
            active_login: Arc::new(Mutex::new(None)),
        }
    }

    pub fn cancel_active_login(&self) {
        if let Ok(mut g) = self.active_login.lock() {
            if let Some(h) = g.take() {
                h.cancel();
            }
        }
    }

    fn cached_app_running(&self) -> bool {
        if let Ok(mut guard) = self.app_running_cache.lock() {
            if guard.0.elapsed() < Duration::from_secs(3) {
                return guard.1;
            }
            let running = self.vault.is_codex_desktop_running();
            *guard = (Instant::now(), running);
            return running;
        }
        false
    }

    fn invalidate_app_running_cache(&self) {
        if let Ok(mut guard) = self.app_running_cache.lock() {
            guard.0 = Instant::now() - Duration::from_secs(10);
        }
    }
}

pub fn generate_session_token() -> String {
    let mut buf = [0u8; 32];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:032x}{:016x}", nanos, std::process::id())
}

pub fn build_ui_state_json(state: &ServerState) -> Value {
    let _ = state.vault.sync_active_quota_from_rollouts();
    let now_ts = now_epoch();
    let vstate = state.vault.load_state();
    let live_slot = state
        .vault
        .get_live_owner_slot_id()
        .unwrap_or_else(|| vstate.active_slot_id.clone());

    let accounts = state.vault.list_accounts();
    let (best_next, next_reason) =
        state
            .vault
            .select_best_next_account(Some(live_slot.as_str()), Some(now_ts));
    let best_slot = best_next.as_ref().map(|b| b.slot_id.clone()).unwrap_or_default();

    let mut rows: Vec<( (i32, i32, i64, i64), Value )> = Vec::with_capacity(accounts.len());
    for acc in accounts {
        let eff = compute_effective_quota(&acc, Some(now_ts));
        let is_active = acc.slot_id == live_slot;
        let is_best = !is_active && acc.slot_id == best_slot;
        let sort_key = (
            if is_active { 0 } else { 1 },
            if is_best { 0 } else { 1 },
            (if eff.eligible { 0 } else { 100_000 })
                + (eff.effective_5h.unwrap_or(50.0) * 100.0) as i64,
            (eff.effective_7d.unwrap_or(50.0) * 100.0) as i64,
        );

        rows.push((
            sort_key,
            json!({
                "slot_id": acc.slot_id,
                "active": is_active,
                "recommended": is_best,
                "label": acc.label,
                "email": acc.email,
                "plan_type": acc.plan_type,
                "workspace_name": acc.workspace_name,
                "last_used_at": acc.last_used_at,
                "last_quota_sync_at": acc.last_quota_sync_at,
                "effective_5h": eff.effective_5h,
                "effective_7d": eff.effective_7d,
                "primary_resets_at": eff.primary_resets_at,
                "secondary_resets_at": eff.secondary_resets_at,
                "manual_cooldown_active": eff.manual_cooldown_active,
                "eligible": eff.eligible,
                "status_code": eff.status_code,
                "status_text": eff.status_text,
                "countdown_5h": eff.countdown_5h,
                "countdown_7d": eff.countdown_7d,
            }),
        ));
    }
    rows.sort_by_key(|item| item.0);
    let account_list: Vec<Value> = rows.into_iter().map(|item| item.1).collect();

    let progress = state
        .refresh_progress
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    json!({
        "now": now_ts,
        "vault_dir": state.vault.vault_dir.to_string_lossy(),
        "codex_desktop_running": state.cached_app_running(),
        "active_slot_id": live_slot,
        "recommended_next_slot_id": if best_slot.is_empty() { Value::Null } else { Value::String(best_slot) },
        "recommended_next_reason": next_reason,
        "refresh_progress": progress,
        "accounts": account_list,
    })
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: &str, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    send_http(stream, status, "application/json; charset=utf-8", &body);
}

fn parse_http_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_uppercase();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0).min(1_048_576);
            }
            headers.insert(key, val);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some((method, target, headers, body))
}

fn extract_query_param(target: &str, key: &str) -> Option<String> {
    let (_, q) = target.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn handle_client(mut stream: TcpStream, state: ServerState) {
    let Some((method, target, headers, body)) = parse_http_request(&mut stream) else {
        return;
    };
    let path = target.split('?').next().unwrap_or(&target);

    if method == "GET" && (path == "/" || path == "/index.html") {
        send_http(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
        );
        return;
    }

    if path.starts_with("/api/") {
        let body_json: Value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(Value::Null)
        };
        let provided_token = headers
            .get("x-auth-token")
            .cloned()
            .or_else(|| extract_query_param(&target, "token"))
            .or_else(|| {
                body_json
                    .get("token")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();

        if provided_token != state.token {
            send_json(
                &mut stream,
                "401 Unauthorized",
                &json!({"ok": false, "error": "Unauthorized"}),
            );
            return;
        }

        if let Ok(mut hb) = state.last_heartbeat.lock() {
            *hb = Instant::now();
        }

        match (method.as_str(), path) {
            ("GET", "/api/ping") => {
                send_json(&mut stream, "200 OK", &json!({"ok": true, "pid": std::process::id()}));
            }
            ("POST", "/api/heartbeat") => {
                send_json(&mut stream, "200 OK", &json!({"ok": true}));
            }
            ("POST", "/api/shutdown") => {
                state.cancel_active_login();
                state.shutdown_flag.store(true, Ordering::SeqCst);
                send_json(&mut stream, "200 OK", &json!({"ok": true}));
            }
            ("GET", "/api/state") => {
                let payload = build_ui_state_json(&state);
                send_json(&mut stream, "200 OK", &payload);
            }
            ("POST", "/api/rotate") => {
                let mark_5h = body_json
                    .get("mark_5h_hit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                match state.vault.rotate_to_best_account(mark_5h, true) {
                    Ok((rec, reason)) => {
                        state.invalidate_app_running_cache();
                        send_json(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "switched_to": rec.email,
                                "label": rec.label,
                                "reason": reason
                            }),
                        );
                    }
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/switch") => {
                let slot_id = body_json
                    .get("slot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let mark_5h = body_json
                    .get("mark_5h_hit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                match state.vault.switch_to_account(slot_id, mark_5h, true) {
                    Ok(rec) => {
                        state.invalidate_app_running_cache();
                        send_json(
                            &mut stream,
                            "200 OK",
                            &json!({"ok": true, "switched_to": rec.email, "label": rec.label}),
                        );
                    }
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/probe") => {
                let slot_id = body_json
                    .get("slot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match state.vault.probe_account_via_app_server(slot_id, 15) {
                    Ok(rec) => send_json(&mut stream, "200 OK", &json!({"ok": true, "slot_id": rec.slot_id})),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/refresh-all") => {
                let already_running = state
                    .refresh_progress
                    .lock()
                    .map(|g| g.running)
                    .unwrap_or(false);
                if already_running {
                    send_json(&mut stream, "200 OK", &json!({"ok": true, "started": false}));
                    return;
                }
                let total = state.vault.list_accounts().len();
                if let Ok(mut g) = state.refresh_progress.lock() {
                    *g = RefreshProgress {
                        running: true,
                        current: 0,
                        total,
                        current_name: String::new(),
                        last_error: String::new(),
                    };
                }
                let st_bg = state.clone();
                thread::spawn(move || {
                    let errs = st_bg.vault.refresh_all_accounts(1800, |cur, tot, name| {
                        if let Ok(mut g) = st_bg.refresh_progress.lock() {
                            g.current = cur;
                            g.total = tot;
                            g.current_name = name.to_string();
                        }
                    });
                    if let Ok(mut g) = st_bg.refresh_progress.lock() {
                        g.running = false;
                        g.last_error = if errs.is_empty() {
                            String::new()
                        } else {
                            format!("{} tài khoản lỗi khi đo quota.", errs.len())
                        };
                    }
                });
                send_json(&mut stream, "200 OK", &json!({"ok": true, "started": true}));
            }
            ("POST", "/api/add-account") => {
                let label = body_json
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match state.vault.add_account_interactive(label) {
                    Ok(rec) => send_json(
                        &mut stream,
                        "200 OK",
                        &json!({"ok": true, "email": rec.email, "label": rec.label, "plan_type": rec.plan_type}),
                    ),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/login/start") => {
                state.cancel_active_login();
                let label = body_json
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match state.vault.start_browserless_login_session(label) {
                    Ok(handle) => {
                        let snap = handle.snapshot();
                        if let Ok(mut g) = state.active_login.lock() {
                            *g = Some(handle);
                        }
                        send_json(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "login_id": snap.login_id,
                                "auth_url": snap.auth_url,
                                "status": snap.status,
                            }),
                        );
                    }
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("GET", "/api/login/status") => {
                let snap_opt = state
                    .active_login
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|h| h.snapshot()));
                match snap_opt {
                    Some(snap) => {
                        let val = serde_json::to_value(snap).unwrap_or_else(|_| json!({"status": "idle"}));
                        send_json(&mut stream, "200 OK", &val);
                    }
                    None => send_json(&mut stream, "200 OK", &json!({"status": "idle"})),
                }
            }
            ("POST", "/api/login/cancel") => {
                state.cancel_active_login();
                send_json(&mut stream, "200 OK", &json!({"ok": true}));
            }
            ("POST", "/api/login/callback") => {
                let cb_url = body_json
                    .get("callback_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match relay_oauth_callback_url(cb_url) {
                    Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/login/open-browser") => {
                let auth_url = body_json
                    .get("auth_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !auth_url.starts_with("https://auth.openai.com/") {
                    send_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({"ok": false, "error": "URL đăng nhập không hợp lệ."}),
                    );
                    return;
                }
                let mut cmd = Command::new("explorer.exe");
                cmd.arg(auth_url);
                #[cfg(windows)]
                cmd.creation_flags(CREATE_NO_WINDOW);
                let _ = cmd.spawn();
                send_json(&mut stream, "200 OK", &json!({"ok": true}));
            }
            ("POST", "/api/rename") => {
                let slot_id = body_json
                    .get("slot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let label = body_json
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if label.trim().is_empty() {
                    send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": "Nhãn không được để trống."}));
                    return;
                }
                match state.vault.set_label(slot_id, label) {
                    Ok(_) => send_json(&mut stream, "200 OK", &json!({"ok": true})),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/cooldown") => {
                let slot_id = body_json
                    .get("slot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let hours = body_json
                    .get("hours")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(5.0);
                match state.vault.set_manual_cooldown(slot_id, hours) {
                    Ok(_) => send_json(&mut stream, "200 OK", &json!({"ok": true})),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/remove") => {
                let slot_id = body_json
                    .get("slot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match state.vault.remove_account(slot_id) {
                    Ok(_) => send_json(&mut stream, "200 OK", &json!({"ok": true})),
                    Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
                }
            }
            ("POST", "/api/shortcuts") => match create_desktop_shortcuts(&state.bin_dir) {
                Ok(paths) => send_json(&mut stream, "200 OK", &json!({"ok": true, "paths": paths})),
                Err(err) => send_json(&mut stream, "400 Bad Request", &json!({"ok": false, "error": err})),
            },
            _ => send_json(&mut stream, "404 Not Found", &json!({"ok": false, "error": "Not found"})),
        }
        return;
    }

    send_http(&mut stream, "404 Not Found", "text/plain", b"Not Found");
}

pub fn spawn_server(
    vault: VaultManager,
    bin_dir: PathBuf,
) -> Result<(SocketAddr, ServerState, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Không thể mở localhost port: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("Không đọc được local_addr: {e}"))?;
    let _ = listener.set_nonblocking(true);

    let token = generate_session_token();
    let state = ServerState::new(vault, token, bin_dir);
    let loop_state = state.clone();

    let handle = thread::spawn(move || {
        while !loop_state.shutdown_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let st = loop_state.clone();
                    thread::spawn(move || handle_client(stream, st));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40));
                }
                Err(_) => break,
            }
        }
    });

    Ok((addr, state, handle))
}

pub fn find_edge_or_chrome() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(pf86) = env::var_os("ProgramFiles(x86)") {
        candidates.push(
            PathBuf::from(&pf86)
                .join("Microsoft")
                .join("Edge")
                .join("Application")
                .join("msedge.exe"),
        );
        candidates.push(
            PathBuf::from(&pf86)
                .join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe"),
        );
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        candidates.push(
            PathBuf::from(&pf)
                .join("Microsoft")
                .join("Edge")
                .join("Application")
                .join("msedge.exe"),
        );
        candidates.push(
            PathBuf::from(&pf)
                .join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe"),
        );
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn open_app_window(url: &str, profile_dir: &Path) -> Option<Child> {
    let _ = fs::create_dir_all(profile_dir);
    if let Some(browser) = find_edge_or_chrome() {
        let mut cmd = Command::new(browser);
        cmd.args([
            &format!("--app={url}"),
            &format!("--user-data-dir={}", profile_dir.display()),
            "--window-size=1080,760",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows",
            "--disable-features=Translate,msEdgeSidebarV2,msHubApps",
        ]);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(child) = cmd.spawn() {
            return Some(child);
        }
    }
    let mut cmd = Command::new("explorer.exe");
    cmd.arg(url);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.spawn();
    None
}

fn is_ui_shell_browser_alive(profile_dir: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let needle = profile_dir
        .to_string_lossy()
        .to_lowercase()
        .replace('\'', "''");
    let ps_cmd = format!(
        "$n = '{needle}'; \
         $p = Get-CimInstance Win32_Process -Filter \"Name = 'msedge.exe' OR Name = 'chrome.exe'\" -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.CommandLine -and $_.CommandLine.ToLower().Contains($n) }} | \
         Select-Object -First 1 ProcessId; \
         if ($p) {{ '1' }}"
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-Command", &ps_cmd]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim() == "1",
        _ => true,
    }
}

fn try_reuse_existing_instance(ui_server_file: &Path, profile_dir: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(ui_server_file) else {
        return false;
    };
    let Ok(info) = serde_json::from_str::<UiServerInfo>(&raw) else {
        return false;
    };
    let addr = format!("127.0.0.1:{}", info.port);
    let Ok(mut stream) = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_millis(350),
    ) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nConnection: close\r\n\r\n",
        info.token
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    if resp.starts_with("HTTP/1.1 200") {
        let url = format!("http://127.0.0.1:{}/#{}", info.port, info.token);
        let _ = open_app_window(&url, profile_dir);
        return true;
    }
    false
}

pub fn run_gui_server(vault: VaultManager, bin_dir: PathBuf) -> Result<(), String> {
    let ui_server_file = vault.vault_dir.join("ui_server.json");
    let ui_shell_dir = vault.vault_dir.join("ui_shell");

    if try_reuse_existing_instance(&ui_server_file, &ui_shell_dir) {
        return Ok(());
    }

    let _ = vault.sync_current_auth_to_vault(false);
    let (addr, state, handle) = spawn_server(vault.clone(), bin_dir)?;

    let info = UiServerInfo {
        port: addr.port(),
        token: state.token.clone(),
        pid: std::process::id(),
    };
    if let Ok(txt) = serde_json::to_string_pretty(&info) {
        let _ = fs::write(&ui_server_file, txt);
    }

    let url = format!("http://127.0.0.1:{}/#{}", addr.port(), state.token);
    let mut browser_child = open_app_window(&url, &ui_shell_dir);

    let launched_at = Instant::now();
    let mut last_alive_check = Instant::now();
    while !state.shutdown_flag.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(400));

        if let Some(ref mut child) = browser_child {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(_)) => {
                    browser_child = None;
                    if launched_at.elapsed() >= Duration::from_secs(4)
                        && !is_ui_shell_browser_alive(&ui_shell_dir)
                    {
                        state.shutdown_flag.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                Err(_) => {
                    browser_child = None;
                }
            }
        } else if last_alive_check.elapsed() >= Duration::from_secs(5) {
            last_alive_check = Instant::now();
            let elapsed_since_hb = state
                .last_heartbeat
                .lock()
                .map(|hb| hb.elapsed())
                .unwrap_or_default();
            if launched_at.elapsed() > Duration::from_secs(8)
                && !is_ui_shell_browser_alive(&ui_shell_dir)
                && elapsed_since_hb > Duration::from_secs(120)
            {
                state.shutdown_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
    }

    // Wait briefly in case browser immediately closed via beacon
    state.cancel_active_login();
    thread::sleep(Duration::from_millis(150));
    let _ = fs::remove_file(&ui_server_file);
    let _ = handle.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{AccountRecord, QuotaWindow};

    fn http_get(port: u16, path: &str, token: Option<&str>) -> String {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        let auth_hdr = token
            .map(|t| format!("X-Auth-Token: {t}\r\n"))
            .unwrap_or_default();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}Connection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn test_http_server_auth_and_state_sanitization() {
        let root = env::temp_dir().join(format!("codex_srv_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vault = VaultManager::new(Some(root.join("vault")), Some(root.join("codex")), false).unwrap();

        let fake_auth = json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "id_token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSIsImVtYWlsIjoidGVzdEBleGFtcGxlLmNvbSJ9.sig",
                "access_token": "SUPER_SECRET_ACCESS_TOKEN",
                "refresh_token": "SUPER_SECRET_REFRESH_TOKEN",
                "account_id": "acct-srv-1",
                "login_owner_id": "own-1"
            }
        });
        fs::create_dir_all(vault.profile_auth_path("acct-srv-1").parent().unwrap()).unwrap();
        fs::write(
            vault.profile_auth_path("acct-srv-1"),
            serde_json::to_string(&fake_auth).unwrap(),
        )
        .unwrap();

        let mut st = vault.load_state();
        st.accounts.insert(
            "acct-srv-1".to_string(),
            AccountRecord {
                slot_id: "acct-srv-1".to_string(),
                email: "test@example.com".to_string(),
                label: "Main".to_string(),
                plan_type: "plus".to_string(),
                primary: QuotaWindow {
                    used_percent: Some(25.0),
                    window_minutes: 300,
                    resets_at: Some(now_epoch() + 3600),
                },
                secondary: QuotaWindow {
                    used_percent: Some(12.0),
                    window_minutes: 10080,
                    resets_at: Some(now_epoch() + 86400),
                },
                ..AccountRecord::default()
            },
        );
        vault.save_state(&st).unwrap();

        let (addr, srv_state, handle) = spawn_server(vault, root.clone()).unwrap();

        // 1. HTML root serves 200 OK
        let html_resp = http_get(addr.port(), "/", None);
        assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(html_resp.contains("Codex Switcher"));

        // 2. /api/state without token -> 401
        let unauth_resp = http_get(addr.port(), "/api/state", None);
        assert!(unauth_resp.starts_with("HTTP/1.1 401 Unauthorized"));

        // 3. /api/state with valid token -> 200 OK & zero leaked secrets
        let ok_resp = http_get(addr.port(), "/api/state", Some(&srv_state.token));
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(ok_resp.contains("test@example.com"));
        assert!(!ok_resp.contains("SUPER_SECRET_ACCESS_TOKEN"));
        assert!(!ok_resp.contains("SUPER_SECRET_REFRESH_TOKEN"));

        srv_state.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&root);
    }
}
