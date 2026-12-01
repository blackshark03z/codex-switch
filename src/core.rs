use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;
#[cfg(not(windows))]
pub const CREATE_NO_WINDOW: u32 = 0;

const EXCLUDED_SERVICE_EXES: &[&str] = &[
    "codex-windows-sandbox-service.exe",
    "elevation_service.exe",
    "elevated_tracing_service.exe",
];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn vault_state_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn switch_op_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CodexInstallation {
    pub install_location: String,
    pub package_family_name: String,
    pub cli_exe: String,
    pub aumid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuotaWindow {
    pub used_percent: Option<f64>,
    pub window_minutes: i64,
    pub resets_at: Option<i64>,
}

impl Default for QuotaWindow {
    fn default() -> Self {
        Self {
            used_percent: None,
            window_minutes: 300,
            resets_at: None,
        }
    }
}

impl QuotaWindow {
    pub fn with_minutes(window_minutes: i64) -> Self {
        Self {
            used_percent: None,
            window_minutes,
            resets_at: None,
        }
    }
}

fn default_secondary() -> QuotaWindow {
    QuotaWindow::with_minutes(10080)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountRecord {
    pub slot_id: String,
    pub email: String,
    pub label: String,
    pub plan_type: String,
    pub workspace_name: String,
    pub login_owner_id: String,
    pub account_id: String,
    pub added_at: i64,
    pub last_used_at: i64,
    pub last_quota_sync_at: i64,
    pub ordinary_usage_allowed: Option<bool>,
    pub spend_control_reached: Option<bool>,
    pub rate_limit_reached_type: Option<String>,
    pub manual_cooldown_until: i64,
    pub primary: QuotaWindow,
    #[serde(default = "default_secondary")]
    pub secondary: QuotaWindow,
}

impl Default for AccountRecord {
    fn default() -> Self {
        Self {
            slot_id: String::new(),
            email: String::new(),
            label: String::new(),
            plan_type: String::new(),
            workspace_name: String::new(),
            login_owner_id: String::new(),
            account_id: String::new(),
            added_at: 0,
            last_used_at: 0,
            last_quota_sync_at: 0,
            ordinary_usage_allowed: None,
            spend_control_reached: None,
            rate_limit_reached_type: None,
            manual_cooldown_until: 0,
            primary: QuotaWindow::with_minutes(300),
            secondary: QuotaWindow::with_minutes(10080),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultState {
    pub version: u32,
    pub active_slot_id: String,
    pub active_switched_at: i64,
    pub codex_installation: Option<CodexInstallation>,
    pub accounts: HashMap<String, AccountRecord>,
}

impl Default for VaultState {
    fn default() -> Self {
        Self {
            version: 1,
            active_slot_id: String::new(),
            active_switched_at: 0,
            codex_installation: None,
            accounts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EffectiveQuota {
    pub effective_5h: Option<f64>,
    pub raw_effective_5h: Option<f64>,
    pub effective_7d: Option<f64>,
    pub primary_resets_at: Option<i64>,
    pub secondary_resets_at: Option<i64>,
    pub manual_cooldown_until: i64,
    pub reset_5h_passed: bool,
    pub reset_7d_passed: bool,
    pub manual_cooldown_active: bool,
    pub eligible: bool,
    pub status_code: String,
    pub status_text: String,
    pub countdown_5h: String,
    pub countdown_7d: String,
    pub next_unblock_ts: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub slot_id: String,
    pub account_id: String,
    pub login_owner_id: String,
    pub sub: String,
    pub email: String,
    pub name: String,
    pub plan_type: String,
    pub last_refresh: String,
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoginSessionSnapshot {
    pub status: String,
    pub login_id: String,
    pub auth_url: String,
    pub slot_id: String,
    pub email: String,
    pub label: String,
    pub plan_type: String,
    pub workspace_name: String,
    pub error: String,
}

#[derive(Clone)]
pub struct LoginSessionHandle {
    snapshot: Arc<Mutex<LoginSessionSnapshot>>,
    child: Arc<Mutex<Option<Child>>>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl LoginSessionHandle {
    pub fn snapshot(&self) -> LoginSessionSnapshot {
        self.snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut g) = self.child.lock() {
            if let Some(mut ch) = g.take() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }
        if let Ok(mut s) = self.snapshot.lock() {
            if s.status == "waiting" {
                s.status = "failed".to_string();
                s.error = "Đã hủy phiên đăng nhập.".to_string();
            }
        }
    }
}

pub fn relay_oauth_callback_url(callback_url: &str) -> Result<(), String> {
    let trimmed = callback_url.trim();
    let idx = trimmed
        .find("/auth/callback?")
        .ok_or_else(|| "URL callback không hợp lệ (cần dạng http://127.0.0.1:1455/auth/callback?code=...).".to_string())?;
    let path_and_query = &trimmed[idx..];
    if !path_and_query.contains("code=") {
        return Err("URL callback thiếu tham số code=.".to_string());
    }

    let addr = "127.0.0.1:1455"
        .parse()
        .map_err(|e| format!("Địa chỉ callback lỗi: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|_| "Không kết nối được tới cổng 1455 trên máy (hãy mở lại link login trước khi dán callback).".to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:1455\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Lỗi gửi callback tới 127.0.0.1:1455: {e}"))?;
    let _ = stream.flush();

    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.1 302") {
        Ok(())
    } else if resp.is_empty() {
        Ok(())
    } else {
        let first_line = resp.lines().next().unwrap_or("Callback error");
        Err(format!("Máy chủ callback báo lỗi: {first_line}"))
    }
}

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn configure_hidden(cmd: &mut Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4 + 3);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return Err("Invalid base64 character".to_string()),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn decode_jwt_payload(token: Option<&str>) -> Value {
    let Some(tok) = token else {
        return Value::Null;
    };
    let mut parts = tok.split('.');
    let _header = parts.next();
    let Some(payload_b64) = parts.next() else {
        return Value::Null;
    };
    let Ok(bytes) = decode_base64url(payload_b64) else {
        return Value::Null;
    };
    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null)
}

fn sanitize_slot_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "default_slot".to_string()
    } else {
        trimmed
    }
}

fn val_str(v: Option<&Value>) -> String {
    v.and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

pub fn inspect_auth_data(auth_val: &Value) -> Result<AuthIdentity, String> {
    let obj = auth_val
        .as_object()
        .ok_or_else(|| "Cấu trúc auth.json không hợp lệ (không phải JSON object).".to_string())?;

    let tokens = obj
        .get("tokens")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "Thiếu trường tokens trong auth.json.".to_string())?;

    let id_claims = decode_jwt_payload(tokens.get("id_token").and_then(|v| v.as_str()));
    let access_claims = decode_jwt_payload(tokens.get("access_token").and_then(|v| v.as_str()));

    let auth_ns_id = id_claims.get("https://api.openai.com/auth");
    let auth_ns_acc = access_claims.get("https://api.openai.com/auth");

    let account_id = [
        val_str(tokens.get("account_id")),
        val_str(auth_ns_id.and_then(|n| n.get("chatgpt_account_id"))),
        val_str(auth_ns_acc.and_then(|n| n.get("chatgpt_account_id"))),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();

    let login_owner_id = val_str(tokens.get("login_owner_id"));
    let sub = [val_str(id_claims.get("sub")), val_str(access_claims.get("sub"))]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();

    let email = [
        val_str(id_claims.get("email")),
        val_str(access_claims.get("email")),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();

    let name = [
        val_str(id_claims.get("name")),
        val_str(access_claims.get("name")),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();

    let plan_type = [
        val_str(auth_ns_id.and_then(|n| n.get("chatgpt_plan_type"))),
        val_str(auth_ns_acc.and_then(|n| n.get("chatgpt_plan_type"))),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();

    let user_part = if !login_owner_id.is_empty() {
        let end = login_owner_id.len().min(16);
        sanitize_slot_id(&login_owner_id[..end])
    } else if !sub.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(sub.as_bytes());
        let digest = hasher.finalize();
        let hex: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
        format!("u_{hex}")
    } else if !email.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(email.to_lowercase().as_bytes());
        let digest = hasher.finalize();
        let hex: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
        format!("e_{hex}")
    } else {
        String::new()
    };

    let ws_part = if !account_id.is_empty() {
        let end = account_id.len().min(18);
        sanitize_slot_id(&account_id[..end])
    } else {
        "personal".to_string()
    };

    let slot_id = if !user_part.is_empty() {
        format!("{user_part}__{ws_part}")
    } else if !account_id.is_empty() {
        ws_part
    } else {
        return Err("Không xác định được account_id, login_owner_id hoặc sub trong auth.json.".to_string());
    };

    Ok(AuthIdentity {
        slot_id,
        account_id,
        login_owner_id,
        sub,
        email,
        name,
        plan_type,
        last_refresh: val_str(obj.get("last_refresh")),
    })
}

pub fn format_countdown_vi(target_ts: Option<i64>, now: Option<i64>, short: bool) -> String {
    let Some(ts) = target_ts else {
        return "Chưa rõ".to_string();
    };
    if ts <= 0 {
        return "Chưa rõ".to_string();
    }
    let now_ts = now.unwrap_or_else(now_epoch);
    let diff = ts - now_ts;
    if diff <= 0 {
        return "Đã hồi mới".to_string();
    }
    let days = diff / 86400;
    let rem = diff % 86400;
    let hours = rem / 3600;
    let rem2 = rem % 3600;
    let mins = if diff >= 60 { (rem2 / 60).max(1) } else { 0 };

    let base = if days > 0 {
        format!("{days}n {hours}g")
    } else if hours > 0 {
        format!("{hours}g {mins}p")
    } else if mins > 0 {
        format!("{mins}p")
    } else {
        format!("{diff}s")
    };

    if short {
        base
    } else {
        format!("Còn {base}")
    }
}

pub fn compute_effective_quota(record: &AccountRecord, now: Option<i64>) -> EffectiveQuota {
    let now_ts = now.unwrap_or_else(now_epoch);

    let p_resets = record.primary.resets_at;
    let reset_5h_passed = matches!(p_resets, Some(r) if r > 0 && now_ts >= r);
    let eff_5h = if reset_5h_passed {
        Some(0.0)
    } else {
        record.primary.used_percent
    };

    let s_resets = record.secondary.resets_at;
    let reset_7d_passed = matches!(s_resets, Some(r) if r > 0 && now_ts >= r);
    let eff_7d = if reset_7d_passed {
        Some(0.0)
    } else {
        record.secondary.used_percent
    };

    let manual_active = record.manual_cooldown_until > now_ts;
    let display_5h = if manual_active && eff_5h.map_or(true, |v| v < 100.0) {
        Some(100.0)
    } else {
        eff_5h
    };

    let blocked_7d = matches!(eff_7d, Some(v) if v >= 98.0);
    let blocked_5h = matches!(eff_5h, Some(v) if v >= 95.0) || manual_active;
    let blocked_server =
        record.ordinary_usage_allowed == Some(false) && !reset_5h_passed && !reset_7d_passed;
    let eligible = !(blocked_7d || blocked_5h || blocked_server);

    let (status_code, status_text) = if blocked_7d {
        ("LIMIT_7D", "Chạm trần tuần")
    } else if manual_active {
        ("MANUAL_COOLDOWN", "Đang hồi 5h")
    } else if blocked_5h || blocked_server {
        ("LIMIT_5H", "Chạm limit 5h")
    } else if eff_5h.is_none() && eff_7d.is_none() {
        ("UNKNOWN", "Chưa đo quota")
    } else if eff_5h.map_or(false, |v| v >= 75.0) || eff_7d.map_or(false, |v| v >= 80.0) {
        ("WARN", "Sắp chạm limit")
    } else {
        ("READY", "Sẵn sàng")
    };

    let mut next_unblock_ts: Option<i64> = None;
    if !eligible {
        let mut candidates: Vec<i64> = Vec::new();
        if blocked_7d {
            if let Some(sr) = s_resets.filter(|&r| r > now_ts) {
                candidates.push(sr);
            }
        }
        if manual_active {
            candidates.push(record.manual_cooldown_until);
        }
        if eff_5h.map_or(false, |v| v >= 95.0) {
            if let Some(pr) = p_resets.filter(|&r| r > now_ts) {
                candidates.push(pr);
            }
        }
        if blocked_server {
            if let Some(pr) = p_resets.filter(|&r| r > now_ts) {
                candidates.push(pr);
            }
            if let Some(sr) = s_resets.filter(|&r| r > now_ts) {
                candidates.push(sr);
            }
        }
        if !candidates.is_empty() {
            next_unblock_ts = if blocked_7d {
                candidates.into_iter().max()
            } else {
                candidates.into_iter().min()
            };
        }
    }

    let primary_effective_reset = if manual_active
        && p_resets.map_or(true, |pr| record.manual_cooldown_until > pr)
    {
        Some(record.manual_cooldown_until)
    } else {
        p_resets
    };

    EffectiveQuota {
        effective_5h: display_5h,
        raw_effective_5h: eff_5h,
        effective_7d: eff_7d,
        primary_resets_at: primary_effective_reset,
        secondary_resets_at: s_resets,
        manual_cooldown_until: record.manual_cooldown_until,
        reset_5h_passed,
        reset_7d_passed,
        manual_cooldown_active: manual_active,
        eligible,
        status_code: status_code.to_string(),
        status_text: status_text.to_string(),
        countdown_5h: format_countdown_vi(primary_effective_reset, Some(now_ts), false),
        countdown_7d: format_countdown_vi(s_resets, Some(now_ts), false),
        next_unblock_ts,
    }
}

fn atomic_write_json<T: Serialize + ?Sized>(path: &Path, data: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Không thể tạo thư mục {}: {e}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("data.json");
    let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_path = path.with_file_name(format!(
        "{file_name}.{}.{seq}.switcher-tmp",
        std::process::id()
    ));
    let content =
        serde_json::to_string_pretty(data).map_err(|e| format!("Lỗi serialize JSON: {e}"))?;

    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Không thể ghi file tạm {}: {e}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("Lỗi ghi dữ liệu {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("Lỗi fsync {}: {e}", tmp_path.display()))?;
    }

    let mut last_err = None;
    for attempt in 0..8 {
        match fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 7 {
                    thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    let err = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    Err(format!("Không thể thay thế nguyên tử {}: {err}", path.display()))
}

fn read_json_value(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Không thể đọc {}: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("JSON không hợp lệ trong {}: {e}", path.display()))?;
    if !val.is_object() {
        return Err(format!("Expected JSON object in {}", path.display()));
    }
    Ok(val)
}

pub fn discover_codex_installation(cached: Option<&CodexInstallation>) -> Result<CodexInstallation, String> {
    if let Some(c) = cached {
        if !c.cli_exe.is_empty() && !c.aumid.is_empty() && Path::new(&c.cli_exe).is_file() {
            return Ok(c.clone());
        }
    }

    let ps_cmd = "Get-AppxPackage -Name 'OpenAI.Codex' | Select-Object -First 1 InstallLocation, PackageFamilyName | ConvertTo-Json -Compress";
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-Command", ps_cmd]);
    configure_hidden(&mut cmd);

    let out = cmd
        .output()
        .map_err(|e| format!("Lỗi chạy PowerShell tìm OpenAI.Codex: {e}"))?;

    if !out.status.success() {
        return Err("Không tìm thấy gói OpenAI.Codex (MSIX) trên máy.".to_string());
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stdout.is_empty() {
        return Err("OpenAI Codex Desktop chưa được cài đặt trên máy.".to_string());
    }

    let parsed: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Không phân tích được thông tin AppxPackage: {e}"))?;
    let install_location = parsed
        .get("InstallLocation")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let package_family_name = parsed
        .get("PackageFamilyName")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let cli_path = Path::new(&install_location)
        .join("app")
        .join("resources")
        .join("codex.exe");
    if install_location.is_empty() || package_family_name.is_empty() || !cli_path.is_file() {
        return Err(format!("Thiếu codex.exe trong thư mục cài đặt: {install_location}"));
    }

    Ok(CodexInstallation {
        install_location,
        package_family_name: package_family_name.clone(),
        cli_exe: cli_path.to_string_lossy().to_string(),
        aumid: format!("{package_family_name}!App"),
    })
}

fn run_app_server_probe(cli_exe: &str, codex_home: &Path, timeout: Duration) -> Result<(Value, Value), String> {
    let mut cmd = Command::new(cli_exe);
    cmd.args(["app-server", "-c", "cli_auth_credentials_store=\"file\""])
        .env("CODEX_HOME", codex_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_hidden(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Không khởi chạy được codex.exe app-server: {e}"))?;

    let reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "codex-switcher", "version": "2.0.0"}}}),
        json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "account/read", "params": {"refreshToken": false}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "account/rateLimits/read", "params": {}}),
    ];

    if let Some(mut stdin) = child.stdin.take() {
        for r in &reqs {
            let line = format!("{}\n", r);
            let _ = stdin.write_all(line.as_bytes());
        }
        let _ = stdin.flush();
        // Keep stdin dropped after flushing or keep handle? Dropping stdin on Windows closes pipe,
        // which can cause app-server to exit before answering if it treats EOF as shutdown.
        // Instead, read stdout in a channel and close child after answers arrive.
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Không mở được stdout của app-server.".to_string())?;

        let (tx, rx) = mpsc::channel::<Value>();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(l) = line else { break };
                let trimmed = l.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    if tx.send(v).is_err() {
                        break;
                    }
                }
            }
        });

        let mut res2: Option<Value> = None;
        let mut res3: Option<Value> = None;
        let deadline = Instant::now() + timeout;

        while Instant::now() < deadline && (res2.is_none() || res3.is_none()) {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(msg) => match msg.get("id").and_then(|v| v.as_i64()) {
                    Some(2) => res2 = Some(msg),
                    Some(3) => res3 = Some(msg),
                    _ => {}
                },
                Err(_) => break,
            }
        }

        let _ = child.kill();
        let _ = child.wait();

        let msg2 = res2.ok_or_else(|| "Timeout khi chờ account/read từ codex app-server.".to_string())?;
        let msg3 = res3.ok_or_else(|| "Timeout khi chờ account/rateLimits/read từ codex app-server.".to_string())?;

        if let Some(err) = msg2.get("error") {
            return Err(format!("account/read lỗi: {err}"));
        }
        if let Some(err) = msg3.get("error") {
            return Err(format!("account/rateLimits/read lỗi: {err}"));
        }

        return Ok((
            msg2.get("result").cloned().unwrap_or(Value::Null),
            msg3.get("result").cloned().unwrap_or(Value::Null),
        ));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err("Không mở được stdin cho codex app-server.".to_string())
}

#[derive(Debug, Clone)]
pub struct VaultManager {
    pub vault_dir: PathBuf,
    pub codex_home: PathBuf,
    pub profiles_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub login_staging_dir: PathBuf,
    pub probe_home_dir: PathBuf,
    pub state_path: PathBuf,
    enforce_acl: bool,
}

impl VaultManager {
    pub fn new(
        vault_dir: Option<PathBuf>,
        codex_home: Option<PathBuf>,
        enforce_acl: bool,
    ) -> Result<Self, String> {
        let home = env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let local_app = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));

        let vdir = vault_dir.unwrap_or_else(|| local_app.join("CodexSwitcher"));
        let chome = codex_home.unwrap_or_else(|| home.join(".codex"));

        let mgr = Self {
            profiles_dir: vdir.join("profiles"),
            backups_dir: vdir.join("backups"),
            login_staging_dir: vdir.join("login_staging"),
            probe_home_dir: vdir.join("probe_home"),
            state_path: vdir.join("state.json"),
            vault_dir: vdir,
            codex_home: chome,
            enforce_acl,
        };
        mgr.ensure_layout()?;
        mgr.reconcile_and_migrate_vault();
        Ok(mgr)
    }

    pub fn reconcile_and_migrate_vault(&self) {
        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_state_unlocked().unwrap_or_default();
        let mut changed = false;

        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            let mut old_dirs: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                        old_dirs.push((name.to_string(), path));
                    }
                }
            }

            for (old_slot, old_dir) in old_dirs {
                let auth_path = old_dir.join("auth.json");
                if !auth_path.is_file() {
                    continue;
                }
                let Ok(auth_val) = read_json_value(&auth_path) else {
                    continue;
                };
                let Ok(meta) = inspect_auth_data(&auth_val) else {
                    continue;
                };
                if meta.slot_id == old_slot {
                    if !state.accounts.contains_key(&old_slot)
                        && self
                            .upsert_account_from_auth(&mut state, &auth_val, "", false)
                            .is_ok()
                    {
                        changed = true;
                    }
                    continue;
                }

                let new_slot = meta.slot_id.clone();
                let new_auth_path = self.profile_auth_path(&new_slot);
                let target_already_present =
                    new_auth_path.is_file() && state.accounts.contains_key(&new_slot);

                if target_already_present {
                    if let Ok(existing_auth) = read_json_value(&new_auth_path) {
                        if let Ok(existing_meta) = inspect_auth_data(&existing_auth) {
                            if !meta.last_refresh.is_empty()
                                && meta.last_refresh > existing_meta.last_refresh
                            {
                                let _ = atomic_write_json(&new_auth_path, &auth_val);
                            }
                        }
                    }
                    state.accounts.remove(&old_slot);
                    let _ = fs::remove_dir_all(&old_dir);
                    changed = true;
                } else {
                    if atomic_write_json(&new_auth_path, &auth_val).is_err() {
                        continue;
                    }
                    let old_rec = state.accounts.remove(&old_slot);
                    let mut migrated = match old_rec {
                        Some(mut r)
                            if r.email.is_empty()
                                || r.email.eq_ignore_ascii_case(&meta.email) =>
                        {
                            r.slot_id = new_slot.clone();
                            r
                        }
                        _ => AccountRecord {
                            slot_id: new_slot.clone(),
                            added_at: now_epoch(),
                            ..AccountRecord::default()
                        },
                    };
                    if !meta.email.is_empty() {
                        migrated.email = meta.email;
                    }
                    if !meta.login_owner_id.is_empty() {
                        migrated.login_owner_id = meta.login_owner_id;
                    }
                    if !meta.account_id.is_empty() {
                        migrated.account_id = meta.account_id;
                    }
                    if migrated.plan_type.is_empty() && !meta.plan_type.is_empty() {
                        migrated.plan_type = meta.plan_type;
                    }
                    if migrated.label.is_empty() {
                        migrated.label = if let Some((prefix, _)) = migrated.email.split_once('@') {
                            prefix.to_string()
                        } else {
                            new_slot.chars().take(8).collect()
                        };
                    }
                    state.accounts.insert(new_slot, migrated);
                    let _ = fs::remove_dir_all(&old_dir);
                    changed = true;
                }
            }
        }

        for candidate in [
            self.backups_dir.join("prev_auth.json"),
            self.codex_home.join("auth.json"),
        ] {
            if !candidate.is_file() {
                continue;
            }
            if let Ok(auth_val) = read_json_value(&candidate) {
                if let Ok(meta) = inspect_auth_data(&auth_val) {
                    if !self.profile_auth_path(&meta.slot_id).is_file()
                        || !state.accounts.contains_key(&meta.slot_id)
                    {
                        if self
                            .upsert_account_from_auth(&mut state, &auth_val, "", false)
                            .is_ok()
                        {
                            changed = true;
                        }
                    }
                }
            }
        }

        if let Some(live_id) = self.get_live_owner_slot_id() {
            if state.active_slot_id != live_id {
                state.active_slot_id = live_id;
                changed = true;
            }
        }

        if changed {
            let _ = self.save_state_unlocked(&state);
        }
    }

    fn ensure_layout(&self) -> Result<(), String> {
        let first_create = !self.vault_dir.exists();
        for d in [
            &self.vault_dir,
            &self.profiles_dir,
            &self.backups_dir,
            &self.login_staging_dir,
            &self.probe_home_dir,
        ] {
            fs::create_dir_all(d).map_err(|e| format!("Không thể tạo thư mục {}: {e}", d.display()))?;
        }
        if first_create && self.enforce_acl && cfg!(windows) {
            self.harden_vault_acl();
        }
        Ok(())
    }

    fn harden_vault_acl(&self) {
        let mut who_cmd = Command::new("whoami");
        who_cmd.args(["/user", "/fo", "csv", "/nh"]);
        configure_hidden(&mut who_cmd);
        let Ok(who) = who_cmd.output() else { return };
        if !who.status.success() {
            return;
        }
        let text = String::from_utf8_lossy(&who.stdout);
        let Some(last) = text.trim().split(',').next_back() else {
            return;
        };
        let sid = last.trim().trim_matches('"');
        if !sid.starts_with("S-1-") {
            return;
        }
        let mut icacls_cmd = Command::new("icacls");
        icacls_cmd.args([
            self.vault_dir.to_string_lossy().as_ref(),
            "/inheritance:r",
            "/grant:r",
            &format!("*{sid}:(OI)(CI)F"),
        ]);
        configure_hidden(&mut icacls_cmd);
        let _ = icacls_cmd.output();
    }

    fn load_state_unlocked(&self) -> Result<VaultState, String> {
        if !self.state_path.is_file() {
            return Ok(VaultState::default());
        }
        let mut last_err = String::new();
        for attempt in 0..5 {
            match fs::read_to_string(&self.state_path) {
                Ok(raw) => match serde_json::from_str::<VaultState>(&raw) {
                    Ok(st) => return Ok(st),
                    Err(e) => last_err = format!("Lỗi parse state.json: {e}"),
                },
                Err(e) => last_err = format!("Lỗi đọc state.json: {e}"),
            }
            if attempt < 4 {
                thread::sleep(Duration::from_millis(20));
            }
        }
        Err(last_err)
    }

    fn save_state_unlocked(&self, state: &VaultState) -> Result<(), String> {
        atomic_write_json(&self.state_path, state)
    }

    pub fn load_state(&self) -> VaultState {
        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        self.load_state_unlocked().unwrap_or_default()
    }

    pub fn save_state(&self, state: &VaultState) -> Result<(), String> {
        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        self.save_state_unlocked(state)
    }

    pub fn get_installation(&self) -> Result<CodexInstallation, String> {
        let cached = {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            self.load_state_unlocked()
                .ok()
                .and_then(|s| s.codex_installation)
        };
        let inst = discover_codex_installation(cached.as_ref())?;
        if cached.as_ref() != Some(&inst) {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut state) = self.load_state_unlocked() {
                state.codex_installation = Some(inst.clone());
                let _ = self.save_state_unlocked(&state);
            }
        }
        Ok(inst)
    }

    pub fn profile_auth_path(&self, slot_id: &str) -> PathBuf {
        self.profiles_dir.join(slot_id).join("auth.json")
    }

    pub fn get_live_owner_slot_id(&self) -> Option<String> {
        let live_auth = self.codex_home.join("auth.json");
        if !live_auth.is_file() {
            return None;
        }
        let val = read_json_value(&live_auth).ok()?;
        let meta = inspect_auth_data(&val).ok()?;
        Some(meta.slot_id)
    }

    pub fn list_accounts(&self) -> Vec<AccountRecord> {
        let state = self.load_state();
        let mut items = Vec::new();
        for (slot_id, mut rec) in state.accounts {
            if rec.slot_id.is_empty() {
                rec.slot_id = slot_id;
            }
            if self.profile_auth_path(&rec.slot_id).is_file() {
                items.push(rec);
            }
        }
        items
    }

    pub fn get_account(&self, slot_id: &str) -> Option<AccountRecord> {
        let state = self.load_state();
        let mut rec = state.accounts.get(slot_id)?.clone();
        if rec.slot_id.is_empty() {
            rec.slot_id = slot_id.to_string();
        }
        Some(rec)
    }

    fn upsert_account_from_auth(
        &self,
        state: &mut VaultState,
        auth_val: &Value,
        label: &str,
        mark_last_used: bool,
    ) -> Result<AccountRecord, String> {
        let meta = inspect_auth_data(auth_val)?;
        let slot_id = meta.slot_id.clone();
        let now_ts = now_epoch();

        atomic_write_json(&self.profile_auth_path(&slot_id), auth_val)?;

        let mut rec = state.accounts.get(&slot_id).cloned().unwrap_or_else(|| AccountRecord {
            slot_id: slot_id.clone(),
            added_at: now_ts,
            ..AccountRecord::default()
        });
        rec.slot_id = slot_id.clone();

        if !meta.email.is_empty() {
            rec.email = meta.email;
        }
        if !meta.plan_type.is_empty() && rec.plan_type.is_empty() {
            rec.plan_type = meta.plan_type;
        }
        if !meta.login_owner_id.is_empty() {
            rec.login_owner_id = meta.login_owner_id;
        }
        if !meta.account_id.is_empty() {
            rec.account_id = meta.account_id;
        }
        let trimmed_lbl = label.trim();
        if !trimmed_lbl.is_empty() {
            rec.label = trimmed_lbl.to_string();
        } else if rec.label.is_empty() {
            rec.label = if let Some((prefix, _)) = rec.email.split_once('@') {
                prefix.to_string()
            } else {
                slot_id.chars().take(8).collect()
            };
        }
        if mark_last_used {
            rec.last_used_at = now_ts;
        }

        state.accounts.insert(slot_id, rec.clone());
        Ok(rec)
    }

    pub fn sync_current_auth_to_vault(&self, create_backup: bool) -> Result<Option<AccountRecord>, String> {
        let live_auth = self.codex_home.join("auth.json");
        if !live_auth.is_file() {
            return Ok(None);
        }
        let auth_val = read_json_value(&live_auth)?;
        if create_backup {
            atomic_write_json(&self.backups_dir.join("prev_auth.json"), &auth_val)?;
        }

        let (rec, slot_id) = {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.load_state_unlocked()?;
            let rec = self.upsert_account_from_auth(&mut state, &auth_val, "", true)?;
            let slot_id = rec.slot_id.clone();
            state.active_slot_id = slot_id.clone();
            self.save_state_unlocked(&state)?;
            (rec, slot_id)
        };
        let _ = self.sync_active_quota_from_rollouts();
        Ok(self.get_account(&slot_id).or(Some(rec)))
    }

    pub fn set_label(&self, slot_id: &str, label: &str) -> Result<AccountRecord, String> {
        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_state_unlocked()?;
        let rec = state
            .accounts
            .get_mut(slot_id)
            .ok_or_else(|| format!("Không tìm thấy tài khoản {slot_id}"))?;
        rec.label = label.trim().to_string();
        let cloned = rec.clone();
        self.save_state_unlocked(&state)?;
        Ok(cloned)
    }

    pub fn set_manual_cooldown(&self, slot_id: &str, hours: f64) -> Result<AccountRecord, String> {
        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_state_unlocked()?;
        let rec = state
            .accounts
            .get_mut(slot_id)
            .ok_or_else(|| format!("Không tìm thấy tài khoản {slot_id}"))?;
        let now_ts = now_epoch();
        rec.manual_cooldown_until = if hours > 0.0 {
            now_ts + (hours * 3600.0) as i64
        } else {
            0
        };
        let cloned = rec.clone();
        self.save_state_unlocked(&state)?;
        Ok(cloned)
    }

    pub fn remove_account(&self, slot_id: &str) -> Result<(), String> {
        {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.load_state_unlocked()?;
            state.accounts.remove(slot_id);
            if state.active_slot_id == slot_id {
                state.active_slot_id.clear();
            }
            self.save_state_unlocked(&state)?;
        }
        let prof_dir = self.profiles_dir.join(slot_id);
        if prof_dir.exists() {
            let _ = fs::remove_dir_all(prof_dir);
        }
        Ok(())
    }

    fn apply_app_server_probe_result(&self, rec: &mut AccountRecord, acct_res: &Value, rl_res: &Value) {
        let ts = now_epoch();
        if let Some(acct) = acct_res.get("account").and_then(|v| v.as_object()) {
            if let Some(email) = acct.get("email").and_then(|v| v.as_str()) {
                if !email.is_empty() {
                    rec.email = email.to_string();
                }
            }
            if let Some(pt) = acct.get("planType").and_then(|v| v.as_str()) {
                if !pt.is_empty() {
                    rec.plan_type = pt.to_string();
                }
            }
            if let Some(ws) = acct.get("workspaceName").and_then(|v| v.as_str()) {
                rec.workspace_name = ws.to_string();
            }
        }

        if let Some(allowed) = rl_res.get("ordinaryUsageAllowed").and_then(|v| v.as_bool()) {
            rec.ordinary_usage_allowed = Some(allowed);
        }

        let rl_opt = rl_res.get("rateLimits").filter(|v| v.is_object()).or_else(|| {
            rl_res.get("rateLimitsByLimitId").and_then(|m| {
                m.get("codex")
                    .or_else(|| m.as_object().and_then(|obj| obj.values().next()))
            })
        });

        if let Some(rl) = rl_opt.and_then(|v| v.as_object()) {
            if rec.plan_type.is_empty() {
                if let Some(pt) = rl.get("planType").and_then(|v| v.as_str()) {
                    rec.plan_type = pt.to_string();
                }
            }
            rec.spend_control_reached = rl.get("spendControlReached").and_then(|v| v.as_bool());
            rec.rate_limit_reached_type = rl
                .get("rateLimitReachedType")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            if let Some(pri) = rl.get("primary").and_then(|v| v.as_object()) {
                rec.primary = QuotaWindow {
                    used_percent: pri.get("usedPercent").and_then(|v| v.as_f64()),
                    window_minutes: pri.get("windowDurationMins").and_then(|v| v.as_i64()).unwrap_or(300),
                    resets_at: pri.get("resetsAt").and_then(|v| v.as_i64()),
                };
            }
            if let Some(sec) = rl.get("secondary").and_then(|v| v.as_object()) {
                rec.secondary = QuotaWindow {
                    used_percent: sec.get("usedPercent").and_then(|v| v.as_f64()),
                    window_minutes: sec.get("windowDurationMins").and_then(|v| v.as_i64()).unwrap_or(10080),
                    resets_at: sec.get("resetsAt").and_then(|v| v.as_i64()),
                };
            }
        }

        if let Some(used) = rec.primary.used_percent {
            if used < 95.0 {
                if let Some(pr) = rec.primary.resets_at {
                    if rec.manual_cooldown_until <= pr {
                        rec.manual_cooldown_until = 0;
                    }
                }
            }
        }
        rec.last_quota_sync_at = ts;
    }

    pub fn sync_active_quota_from_rollouts(&self) -> Option<AccountRecord> {
        let live_slot = self.get_live_owner_slot_id()?;
        let (switched_at, prev_sync_at, existing_snapshot) = {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let state = self.load_state_unlocked().ok()?;
            let rec = state.accounts.get(&live_slot)?.clone();
            (state.active_switched_at, rec.last_quota_sync_at, rec)
        };

        let sessions_dir = self.codex_home.join("sessions");
        if !sessions_dir.is_dir() {
            return None;
        }

        let mut files: Vec<(i64, PathBuf)> = Vec::new();
        collect_jsonl_files(&sessions_dir, switched_at, &mut files);
        if files.is_empty() {
            return None;
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));

        for (mtime, path) in files.into_iter().take(5) {
            let Some(rate_limits) = extract_latest_rate_limits_from_jsonl(&path) else {
                continue;
            };
            if mtime <= prev_sync_at && prev_sync_at > 0 {
                return Some(existing_snapshot);
            }
            if self.get_live_owner_slot_id().as_deref() != Some(live_slot.as_str()) {
                return None;
            }
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.load_state_unlocked().ok()?;
            let Some(rec) = state.accounts.get_mut(&live_slot) else {
                return None;
            };
            if mtime <= rec.last_quota_sync_at && rec.last_quota_sync_at > 0 {
                return Some(rec.clone());
            }
            if let Some(pri) = rate_limits.get("primary").and_then(|v| v.as_object()) {
                rec.primary = QuotaWindow {
                    used_percent: pri.get("used_percent").and_then(|v| v.as_f64()),
                    window_minutes: pri.get("window_minutes").and_then(|v| v.as_i64()).unwrap_or(300),
                    resets_at: pri.get("resets_at").and_then(|v| v.as_i64()),
                };
            }
            if let Some(sec) = rate_limits.get("secondary").and_then(|v| v.as_object()) {
                rec.secondary = QuotaWindow {
                    used_percent: sec.get("used_percent").and_then(|v| v.as_f64()),
                    window_minutes: sec.get("window_minutes").and_then(|v| v.as_i64()).unwrap_or(10080),
                    resets_at: sec.get("resets_at").and_then(|v| v.as_i64()),
                };
            }
            if rec.plan_type.is_empty() {
                if let Some(pt) = rate_limits.get("plan_type").and_then(|v| v.as_str()) {
                    rec.plan_type = pt.to_string();
                }
            }
            rec.last_quota_sync_at = mtime;
            let updated = rec.clone();
            let _ = self.save_state_unlocked(&state);
            return Some(updated);
        }
        None
    }

    pub fn probe_account_via_app_server(&self, slot_id: &str, timeout_secs: u64) -> Result<AccountRecord, String> {
        let prof_auth = self.profile_auth_path(slot_id);
        if !prof_auth.is_file() {
            return Err(format!("Không tìm thấy auth.json của slot {slot_id}"));
        }

        let inst = self.get_installation()?;
        if self.get_account(slot_id).is_none() {
            return Err(format!("Slot {slot_id} chưa được đăng ký trong state.json"));
        }

        // Choose the freshest verified auth.json for this exact slot_id.
        let mut source_auth = read_json_value(&prof_auth)?;
        let live_auth = self.codex_home.join("auth.json");
        if live_auth.is_file() {
            if let Ok(live_val) = read_json_value(&live_auth) {
                if let Ok(live_meta) = inspect_auth_data(&live_val) {
                    if live_meta.slot_id == slot_id {
                        source_auth = live_val;
                    }
                }
            }
        }

        // Always probe in an isolated unique directory so concurrent switches or probes
        // can NEVER cross-contaminate or overwrite another account's auth.json.
        let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let slot_probe = self
            .probe_home_dir
            .join(format!("{slot_id}_{}_{seq}", std::process::id()));
        fs::create_dir_all(&slot_probe)
            .map_err(|e| format!("Không thể tạo probe_home: {e}"))?;
        let cfg_path = slot_probe.join("config.toml");
        let _ = fs::write(&cfg_path, "cli_auth_credentials_store = \"file\"\n");

        let probe_auth = slot_probe.join("auth.json");
        if let Err(e) = atomic_write_json(&probe_auth, &source_auth) {
            let _ = fs::remove_dir_all(&slot_probe);
            return Err(e);
        }

        let timeout = Duration::from_secs(timeout_secs);
        let probe_res = run_app_server_probe(&inst.cli_exe, &slot_probe, timeout);
        if probe_auth.is_file() {
            if let Ok(updated) = read_json_value(&probe_auth) {
                if let Ok(updated_meta) = inspect_auth_data(&updated) {
                    if updated_meta.slot_id == slot_id {
                        let _ = atomic_write_json(&prof_auth, &updated);
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&slot_probe);
        let (acct_res, rl_res) = probe_res?;

        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_state_unlocked()?;
        let rec = state
            .accounts
            .get_mut(slot_id)
            .ok_or_else(|| format!("Slot {slot_id} không còn trong state.json"))?;
        self.apply_app_server_probe_result(rec, &acct_res, &rl_res);
        let cloned = rec.clone();
        self.save_state_unlocked(&state)?;
        Ok(cloned)
    }

    pub fn refresh_all_accounts<F>(
        &self,
        delay_ms: u64,
        mut progress_cb: F,
    ) -> HashMap<String, String>
    where
        F: FnMut(usize, usize, &str),
    {
        let accounts = self.list_accounts();
        let total = accounts.len();
        let mut errors = HashMap::new();
        for (idx, acc) in accounts.iter().enumerate() {
            let name = if !acc.email.is_empty() {
                acc.email.as_str()
            } else if !acc.label.is_empty() {
                acc.label.as_str()
            } else {
                acc.slot_id.as_str()
            };
            progress_cb(idx + 1, total, name);
            if let Err(err) = self.probe_account_via_app_server(&acc.slot_id, 15) {
                errors.insert(acc.slot_id.clone(), err);
            }
            if idx + 1 < total && delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
        }
        errors
    }

    pub fn add_account_interactive(&self, label: &str) -> Result<AccountRecord, String> {
        let _ = self.sync_current_auth_to_vault(false);
        let inst = self.get_installation()?;

        fs::create_dir_all(&self.login_staging_dir)
            .map_err(|e| format!("Không thể tạo login_staging: {e}"))?;
        fs::write(
            self.login_staging_dir.join("config.toml"),
            "cli_auth_credentials_store = \"file\"\n",
        )
        .map_err(|e| format!("Không thể ghi config.toml cho login_staging: {e}"))?;

        let staging_auth = self.login_staging_dir.join("auth.json");
        if staging_auth.exists() {
            let _ = fs::remove_file(&staging_auth);
        }

        let mut cmd = Command::new(&inst.cli_exe);
        cmd.args(["-c", "cli_auth_credentials_store=\"file\"", "login"])
            .env("CODEX_HOME", &self.login_staging_dir);
        configure_hidden(&mut cmd);

        let out = cmd
            .output()
            .map_err(|e| format!("Không thể chạy codex login: {e}"))?;

        if !out.status.success() || !staging_auth.is_file() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(format!("Đăng nhập tài khoản mới thất bại hoặc đã hủy. {detail}"));
        }

        let auth_val = read_json_value(&staging_auth)?;
        let mut rec = {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.load_state_unlocked()?;
            let rec = self.upsert_account_from_auth(&mut state, &auth_val, label, false)?;
            self.save_state_unlocked(&state)?;
            rec
        };

        if let Ok((acct_res, rl_res)) =
            run_app_server_probe(&inst.cli_exe, &self.login_staging_dir, Duration::from_secs(15))
        {
            if staging_auth.is_file() {
                if let Ok(updated) = read_json_value(&staging_auth) {
                    if inspect_auth_data(&updated).map(|m| m.slot_id) == Ok(rec.slot_id.clone()) {
                        let _ = atomic_write_json(&self.profile_auth_path(&rec.slot_id), &updated);
                    }
                }
            }
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut st2) = self.load_state_unlocked() {
                let target = st2
                    .accounts
                    .entry(rec.slot_id.clone())
                    .or_insert_with(|| rec.clone());
                self.apply_app_server_probe_result(target, &acct_res, &rl_res);
                rec = target.clone();
                let _ = self.save_state_unlocked(&st2);
            }
        }

        let _ = fs::remove_file(&staging_auth);
        Ok(rec)
    }

    pub fn start_browserless_login_session(
        &self,
        initial_label: &str,
    ) -> Result<LoginSessionHandle, String> {
        let _ = self.sync_current_auth_to_vault(false);
        let inst = self.get_installation()?;

        fs::create_dir_all(&self.login_staging_dir)
            .map_err(|e| format!("Không thể tạo login_staging: {e}"))?;
        fs::write(
            self.login_staging_dir.join("config.toml"),
            "cli_auth_credentials_store = \"file\"\n",
        )
        .map_err(|e| format!("Không thể ghi config.toml cho login_staging: {e}"))?;

        let staging_auth = self.login_staging_dir.join("auth.json");
        for leftover in ["auth.json", "auth.json.lock", "auth.lock"] {
            let p = self.login_staging_dir.join(leftover);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }

        let mut cmd = Command::new(&inst.cli_exe);
        cmd.args(["app-server", "-c", "cli_auth_credentials_store=\"file\""])
            .env("CODEX_HOME", &self.login_staging_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_hidden(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Không thể khởi chạy codex app-server để tạo link login: {e}"))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Không mở được stdin của app-server.".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Không mở được stdout của app-server.".to_string())?;

        let reqs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "codex-switcher", "version": "2.0.0"}}}),
            json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "account/login/start", "params": {"type": "chatgpt"}}),
        ];
        for r in &reqs {
            let line = format!("{r}\n");
            stdin
                .write_all(line.as_bytes())
                .map_err(|e| format!("Lỗi gửi RPC login tới app-server: {e}"))?;
        }
        let _ = stdin.flush();

        let (tx, rx) = mpsc::channel::<Value>();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(l) = line else { break };
                let trimmed = l.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    if tx.send(v).is_err() {
                        break;
                    }
                }
            }
        });

        let startup_deadline = Instant::now() + Duration::from_secs(12);
        let mut start_msg: Option<Value> = None;
        while Instant::now() < startup_deadline {
            let rem = startup_deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(msg) if msg.get("id").and_then(|v| v.as_i64()) == Some(2) => {
                    start_msg = Some(msg);
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        let Some(msg2) = start_msg else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(
                "Timeout khi tạo link login (kiểm tra xem cổng 1455 có đang bị tiến trình khác chiếm không)."
                    .to_string(),
            );
        };

        if let Some(err) = msg2.get("error") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Không tạo được link login: {err}"));
        }

        let result = msg2.get("result").cloned().unwrap_or(Value::Null);
        let auth_url = result
            .get("authUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let login_id = result
            .get("loginId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        if auth_url.is_empty() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("codex app-server không trả về authUrl.".to_string());
        }

        let snapshot = Arc::new(Mutex::new(LoginSessionSnapshot {
            status: "waiting".to_string(),
            login_id: login_id.clone(),
            auth_url: auth_url.clone(),
            slot_id: String::new(),
            email: String::new(),
            label: initial_label.trim().to_string(),
            plan_type: String::new(),
            workspace_name: String::new(),
            error: String::new(),
        }));
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let handle = LoginSessionHandle {
            snapshot: Arc::clone(&snapshot),
            child: Arc::clone(&child_arc),
            cancelled: Arc::clone(&cancelled),
        };

        let vault_bg = self.clone();
        let label_bg = initial_label.trim().to_string();
        let cli_bg = inst.cli_exe.clone();

        thread::spawn(move || {
            let _keep_stdin_alive = stdin;
            let deadline = Instant::now() + Duration::from_secs(300);
            let mut completed_ok = false;
            let mut fail_reason = String::new();

            while Instant::now() < deadline {
                if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }

                match rx.recv_timeout(Duration::from_millis(350)) {
                    Ok(msg) => {
                        if msg.get("method").and_then(|v| v.as_str()) == Some("account/login/completed")
                        {
                            let params = msg.get("params").unwrap_or(&Value::Null);
                            let ok = params.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                            if ok {
                                completed_ok = true;
                                break;
                            } else {
                                fail_reason = params
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Đăng nhập bị hủy hoặc thất bại.")
                                    .to_string();
                                break;
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if staging_auth.is_file() {
                            completed_ok = true;
                        } else {
                            fail_reason = "Phiên chờ đăng nhập đã đóng bất ngờ.".to_string();
                        }
                        break;
                    }
                }

                if staging_auth.is_file() {
                    if let Ok(val) = read_json_value(&staging_auth) {
                        if inspect_auth_data(&val).is_ok() {
                            completed_ok = true;
                            break;
                        }
                    }
                }
            }

            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }

            if completed_ok {
                thread::sleep(Duration::from_millis(250));
            }

            if let Ok(mut g) = child_arc.lock() {
                if let Some(mut ch) = g.take() {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
            }

            if !completed_ok {
                let err_msg = if fail_reason.is_empty() {
                    "Hết thời gian chờ đăng nhập (5 phút).".to_string()
                } else {
                    fail_reason
                };
                if let Ok(mut s) = snapshot.lock() {
                    s.status = "failed".to_string();
                    s.error = err_msg;
                }
                let _ = fs::remove_file(&staging_auth);
                return;
            }

            match read_json_value(&staging_auth) {
                Ok(auth_val) => {
                    let save_res: Result<AccountRecord, String> = (|| {
                        let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
                        let mut st = vault_bg.load_state_unlocked()?;
                        let rec = vault_bg.upsert_account_from_auth(&mut st, &auth_val, &label_bg, false)?;
                        vault_bg.save_state_unlocked(&st)?;
                        Ok(rec)
                    })();
                    match save_res {
                        Ok(mut rec) => {
                            if let Ok((acct_res, rl_res)) = run_app_server_probe(
                                &cli_bg,
                                &vault_bg.login_staging_dir,
                                Duration::from_secs(15),
                            ) {
                                if staging_auth.is_file() {
                                    if let Ok(updated) = read_json_value(&staging_auth) {
                                        if inspect_auth_data(&updated).map(|m| m.slot_id)
                                            == Ok(rec.slot_id.clone())
                                        {
                                            let _ = atomic_write_json(
                                                &vault_bg.profile_auth_path(&rec.slot_id),
                                                &updated,
                                            );
                                        }
                                    }
                                }
                                let _guard =
                                    vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
                                if let Ok(mut st2) = vault_bg.load_state_unlocked() {
                                    let target = st2
                                        .accounts
                                        .entry(rec.slot_id.clone())
                                        .or_insert_with(|| rec.clone());
                                    vault_bg.apply_app_server_probe_result(
                                        target,
                                        &acct_res,
                                        &rl_res,
                                    );
                                    rec = target.clone();
                                    let _ = vault_bg.save_state_unlocked(&st2);
                                }
                            }
                            if let Ok(mut s) = snapshot.lock() {
                                s.status = "completed".to_string();
                                s.slot_id = rec.slot_id;
                                s.email = rec.email;
                                s.label = rec.label;
                                s.plan_type = rec.plan_type;
                                s.workspace_name = rec.workspace_name;
                            }
                        }
                        Err(e) => {
                            if let Ok(mut s) = snapshot.lock() {
                                s.status = "failed".to_string();
                                s.error = e;
                            }
                        }
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = snapshot.lock() {
                        s.status = "failed".to_string();
                        s.error = e;
                    }
                }
            }
            let _ = fs::remove_file(&staging_auth);
        });

        Ok(handle)
    }

    pub fn select_best_next_account(
        &self,
        exclude_slot_id: Option<&str>,
        now: Option<i64>,
    ) -> (Option<AccountRecord>, String) {
        let now_ts = now.unwrap_or_else(now_epoch);
        let accounts: Vec<AccountRecord> = self
            .list_accounts()
            .into_iter()
            .filter(|a| exclude_slot_id.map_or(true, |ex| a.slot_id != ex))
            .collect();

        if accounts.is_empty() {
            return (
                None,
                "Chưa có tài khoản dự phòng trong pool. Hãy bấm '+ Thêm Tài Khoản'.".to_string(),
            );
        }

        let mut eligible: Vec<((i64, i64, i64), AccountRecord)> = Vec::new();
        let mut soonest_ts: Option<i64> = None;
        let mut soonest_acc: Option<AccountRecord> = None;

        for acc in accounts {
            let eff = compute_effective_quota(&acc, Some(now_ts));
            if eff.eligible {
                let s5 = (eff.effective_5h.unwrap_or(50.0) * 100.0) as i64;
                let s7 = (eff.effective_7d.unwrap_or(50.0) * 100.0) as i64;
                eligible.push(((s5, s7, acc.last_used_at), acc));
            } else if let Some(unblock) = eff.next_unblock_ts {
                if soonest_ts.map_or(true, |cur| unblock < cur) {
                    soonest_ts = Some(unblock);
                    soonest_acc = Some(acc);
                }
            }
        }

        if !eligible.is_empty() {
            eligible.sort_by_key(|item| item.0);
            let best = eligible.remove(0).1;
            let eff = compute_effective_quota(&best, Some(now_ts));
            let p_str = eff
                .effective_5h
                .map_or_else(|| "?".to_string(), |v| format!("{v:.0}%"));
            let w_str = eff
                .effective_7d
                .map_or_else(|| "?".to_string(), |v| format!("{v:.0}%"));
            return (Some(best), format!("5h: {p_str} | Tuần: {w_str}"));
        }

        if let (Some(acc), Some(ts)) = (soonest_acc, soonest_ts) {
            let name = if !acc.email.is_empty() {
                acc.email
            } else if !acc.label.is_empty() {
                acc.label
            } else {
                acc.slot_id
            };
            return (
                None,
                format!(
                    "Tất cả tài khoản dự phòng đang chạm giới hạn. Hồi sớm nhất: {name} ({}).",
                    format_countdown_vi(Some(ts), Some(now_ts), false)
                ),
            );
        }

        (
            None,
            "Tất cả tài khoản dự phòng hiện đang chạm giới hạn hoặc tạm khóa.".to_string(),
        )
    }

    pub fn list_user_codex_pids(&self) -> Vec<ProcessEntry> {
        if !cfg!(windows) {
            return Vec::new();
        }
        let prefix = self
            .get_installation()
            .map(|i| i.install_location.to_lowercase())
            .unwrap_or_default();
        let my_pid = std::process::id() as u64;
        let ps_cmd = "Get-CimInstance Win32_Process | Where-Object { $_.SessionId -ne 0 -and $_.ExecutablePath } | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath | ConvertTo-Json -Compress";
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-Command", ps_cmd]);
        configure_hidden(&mut cmd);

        let Ok(out) = cmd.output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if stdout.is_empty() {
            return Vec::new();
        }
        let Ok(val) = serde_json::from_str::<Value>(&stdout) else {
            return Vec::new();
        };
        let items: Vec<Value> = match val {
            Value::Array(arr) => arr,
            Value::Object(_) => vec![val],
            _ => return Vec::new(),
        };

        let mut matched = Vec::new();
        for item in items {
            let exe = val_str(item.get("ExecutablePath"));
            let name = val_str(item.get("Name"));
            let lower_name = name.to_lowercase();
            if exe.is_empty() || EXCLUDED_SERVICE_EXES.contains(&lower_name.as_str()) {
                continue;
            }
            let Some(pid) = item.get("ProcessId").and_then(|v| v.as_u64()) else {
                continue;
            };
            let ppid = item.get("ParentProcessId").and_then(|v| v.as_u64()).unwrap_or(0);
            if pid == my_pid || ppid == my_pid {
                continue;
            }
            let exe_lower = exe.to_lowercase();
            let in_install_dir = !prefix.is_empty() && exe_lower.starts_with(&prefix);
            let is_windowsapps_codex =
                exe_lower.contains("\\windowsapps\\openai.codex_") && lower_name == "codex.exe";
            if in_install_dir || is_windowsapps_codex {
                matched.push(ProcessEntry {
                    pid: pid as u32,
                    name,
                    path: exe,
                });
            }
        }
        matched
    }

    pub fn is_codex_desktop_running(&self) -> bool {
        !self.list_user_codex_pids().is_empty()
    }

    fn close_codex_desktop_and_verify(&self, timeout: Duration) -> Result<(), String> {
        if !cfg!(windows) {
            return Ok(());
        }
        let procs = self.list_user_codex_pids();
        if procs.is_empty() {
            return Ok(());
        }
        for p in &procs {
            let mut cmd = Command::new("taskkill");
            cmd.args(["/PID", &p.pid.to_string()]);
            configure_hidden(&mut cmd);
            let _ = cmd.output();
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.list_user_codex_pids().is_empty() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }

        for round in 0..2 {
            let remaining = self.list_user_codex_pids();
            if remaining.is_empty() {
                return Ok(());
            }
            for p in remaining {
                let mut cmd = Command::new("taskkill");
                cmd.args(["/F", "/T", "/PID", &p.pid.to_string()]);
                configure_hidden(&mut cmd);
                let _ = cmd.output();
            }
            let verify_deadline = Instant::now() + Duration::from_millis(1200);
            while Instant::now() < verify_deadline {
                if self.list_user_codex_pids().is_empty() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(200));
            }
            if round == 1 && !self.list_user_codex_pids().is_empty() {
                return Err(
                    "Không thể đóng hoàn toàn OpenAI Codex Desktop (app có thể đang chạy quyền Administrator). Hãy đóng Codex Desktop thủ công rồi bấm đổi lại."
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    pub fn close_codex_desktop_gracefully(&self, timeout: Duration) {
        let _ = self.close_codex_desktop_and_verify(timeout);
    }

    pub fn launch_codex_desktop(&self) -> Result<(), String> {
        if !cfg!(windows) {
            return Ok(());
        }
        let inst = self.get_installation()?;
        let mut cmd = Command::new("explorer.exe");
        cmd.arg(format!("shell:AppsFolder\\{}", inst.aumid));
        configure_hidden(&mut cmd);
        cmd.spawn()
            .map_err(|e| format!("Không thể mở lại Codex Desktop: {e}"))?;
        Ok(())
    }

    fn switch_to_account_inner(
        &self,
        target_slot_id: &str,
        mark_current_5h_hit: bool,
        restart_app: bool,
    ) -> Result<AccountRecord, String> {
        let target_auth_path = self.profile_auth_path(target_slot_id);
        if !target_auth_path.is_file() {
            return Err(format!("Không tìm thấy auth.json của tài khoản {target_slot_id}"));
        }

        let target_auth_val = read_json_value(&target_auth_path)?;
        let target_meta = inspect_auth_data(&target_auth_val)?;
        if target_meta.slot_id != target_slot_id {
            return Err(format!(
                "File auth.json của slot {target_slot_id} không khớp danh tính ({}). Hãy đóng và mở lại Codex Switcher để đồng bộ lại kho.",
                target_meta.slot_id
            ));
        }

        if restart_app {
            self.close_codex_desktop_and_verify(Duration::from_millis(3000))?;
        }

        let outgoing = self.sync_current_auth_to_vault(true)?;
        let now_ts = now_epoch();

        if mark_current_5h_hit {
            if let Some(out_rec) = outgoing.filter(|o| o.slot_id != target_slot_id) {
                let eff_out = compute_effective_quota(&out_rec, Some(now_ts));
                let already_5h = eff_out.raw_effective_5h.map_or(false, |v| v >= 95.0)
                    && out_rec.primary.resets_at.map_or(false, |r| r > now_ts);
                if !already_5h {
                    let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    let mut state = self.load_state_unlocked()?;
                    if let Some(mut raw_out) = state.accounts.get(&out_rec.slot_id).cloned() {
                        raw_out.manual_cooldown_until = match raw_out.primary.resets_at {
                            Some(pr) if pr > now_ts => pr,
                            _ => now_ts + 5 * 3600,
                        };
                        state.accounts.insert(out_rec.slot_id, raw_out);
                        self.save_state_unlocked(&state)?;
                    }
                }
            }
        }

        fs::create_dir_all(&self.codex_home)
            .map_err(|e| format!("Không thể tạo thư mục .codex: {e}"))?;
        let live_auth_path = self.codex_home.join("auth.json");
        atomic_write_json(&live_auth_path, &target_auth_val)?;

        let written_val = read_json_value(&live_auth_path)?;
        let written_meta = inspect_auth_data(&written_val)?;
        if written_meta.slot_id != target_slot_id {
            return Err(format!(
                "Ghi ~/.codex/auth.json không khớp tài khoản đích (mong đợi {target_slot_id}, đọc lại thấy {}).",
                written_meta.slot_id
            ));
        }

        let target_rec = {
            let _guard = vault_state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.load_state_unlocked()?;
            let rec = if let Some(mut existing) = state.accounts.get(target_slot_id).cloned() {
                existing.last_used_at = now_ts;
                state.accounts.insert(target_slot_id.to_string(), existing.clone());
                existing
            } else {
                self.upsert_account_from_auth(&mut state, &target_auth_val, "", true)?
            };
            state.active_slot_id = target_slot_id.to_string();
            state.active_switched_at = now_ts;
            self.save_state_unlocked(&state)?;
            rec
        };

        if restart_app {
            self.launch_codex_desktop()?;
        }

        Ok(target_rec)
    }

    pub fn switch_to_account(
        &self,
        target_slot_id: &str,
        mark_current_5h_hit: bool,
        restart_app: bool,
    ) -> Result<AccountRecord, String> {
        let _sw_guard = switch_op_lock().lock().unwrap_or_else(|e| e.into_inner());
        self.switch_to_account_inner(target_slot_id, mark_current_5h_hit, restart_app)
    }

    pub fn rotate_to_best_account(
        &self,
        mark_current_5h_hit: bool,
        restart_app: bool,
    ) -> Result<(AccountRecord, String), String> {
        let _sw_guard = switch_op_lock().lock().unwrap_or_else(|e| e.into_inner());
        let current = self.sync_current_auth_to_vault(false)?;
        let exclude = current
            .map(|c| c.slot_id)
            .or_else(|| self.get_live_owner_slot_id());
        let (best_opt, reason) = self.select_best_next_account(exclude.as_deref(), None);
        let best = best_opt.ok_or(reason.clone())?;
        let switched =
            self.switch_to_account_inner(&best.slot_id, mark_current_5h_hit, restart_app)?;
        Ok((switched, reason))
    }
}

fn collect_jsonl_files(dir: &Path, min_mtime: i64, out: &mut Vec<(i64, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_jsonl_files(&path, min_mtime, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    let secs = modified
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    if min_mtime == 0 || secs >= min_mtime {
                        out.push((secs, path));
                    }
                }
            }
        }
    }
}

fn extract_latest_rate_limits_from_jsonl(path: &Path) -> Option<Value> {
    let mut f = File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let read_from = size.saturating_sub(262_144);
    if read_from > 0 {
        f.seek(SeekFrom::Start(read_from)).ok()?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if read_from > 0 && !lines.is_empty() {
        lines.remove(0);
    }

    for line in lines.into_iter().rev() {
        if !line.contains("rate_limits") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(rl) = obj.get("payload").and_then(|p| p.get("rate_limits")) {
            if rl.is_object() {
                return Some(rl.clone());
            }
        }
        if let Some(rl) = obj.get("rate_limits") {
            if rl.is_object() {
                return Some(rl.clone());
            }
        }
    }
    None
}

pub fn create_desktop_shortcuts(bin_dir: &Path) -> Result<Vec<String>, String> {
    if !cfg!(windows) {
        return Err("Chỉ hỗ trợ tạo shortcut trên Windows.".to_string());
    }
    let gui_exe = bin_dir.join("Codex-Switcher.exe");
    let oneclick_exe = bin_dir.join("Codex-1Click-Next.exe");
    if !gui_exe.is_file() || !oneclick_exe.is_file() {
        return Err(format!(
            "Thiếu file thực thi trong {}. Hãy build bản release trước.",
            bin_dir.display()
        ));
    }

    let gui_str = gui_exe.to_string_lossy().replace('\'', "''");
    let one_str = oneclick_exe.to_string_lossy().replace('\'', "''");
    let work_str = bin_dir.to_string_lossy().replace('\'', "''");

    let ps_script = format!(
        "$WshShell = New-Object -ComObject WScript.Shell; \
         $Desktop = [Environment]::GetFolderPath('Desktop'); \
         $s1 = $WshShell.CreateShortcut((Join-Path $Desktop 'Codex Switcher.lnk')); \
         $s1.TargetPath = '{gui_str}'; \
         $s1.WorkingDirectory = '{work_str}'; \
         $s1.Description = 'Mo bang dieu khien han muc 5h/tuan va doi acc Codex'; \
         $s1.Save(); \
         $s2 = $WshShell.CreateShortcut((Join-Path $Desktop 'Codex Doi Acc 5h (1-Click).lnk')); \
         $s2.TargetPath = '{one_str}'; \
         $s2.WorkingDirectory = '{work_str}'; \
         $s2.Description = 'Danh dau cham limit 5h va doi sang acc Codex tot nhat trong 1 click'; \
         $s2.Save(); \
         Write-Output (Join-Path $Desktop 'Codex Switcher.lnk'); \
         Write-Output (Join-Path $Desktop 'Codex Doi Acc 5h (1-Click).lnk')"
    );

    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-Command", &ps_script]);
    configure_hidden(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("Lỗi chạy PowerShell tạo shortcut: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64url(s: &str) -> String {
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bytes = s.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(table[((n >> 18) & 63) as usize] as char);
            out.push(table[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(table[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(table[(n & 63) as usize] as char);
            }
        }
        out
    }

    fn make_auth(account_id: &str, owner: &str, email: &str, plan: &str, rt: &str) -> Value {
        let header = b64url(r#"{"alg":"none"}"#);
        let payload = b64url(&format!(
            r#"{{"sub":"sub-{account_id}","email":"{email}","https://api.openai.com/auth":{{"chatgpt_plan_type":"{plan}","chatgpt_account_id":"{account_id}"}}}}"#
        ));
        let jwt = format!("{header}.{payload}.sig");
        json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": jwt,
                "access_token": "acc_dummy",
                "refresh_token": rt,
                "oauth_provenance": "chatgpt",
                "login_owner_id": owner,
                "account_id": account_id
            },
            "last_refresh": "2026-11-25T10:00:00Z"
        })
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "codex_switcher_test_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_inspect_auth_separates_workspaces_on_same_email() {
        let ws1 = make_auth("acct-team-1", "owner-1", "dev@example.com", "team", "rt1");
        let ws2 = make_auth("acct-plus-2", "owner-1", "dev@example.com", "plus", "rt2");
        let m1 = inspect_auth_data(&ws1).unwrap();
        let m2 = inspect_auth_data(&ws2).unwrap();
        assert_eq!(m1.email, "dev@example.com");
        assert_eq!(m1.plan_type, "team");
        assert_eq!(m2.plan_type, "plus");
        assert_ne!(m1.slot_id, m2.slot_id);
    }

    #[test]
    fn test_two_way_refresh_token_preservation() {
        let root = temp_dir("2way");
        let vault_dir = root.join("vault");
        let codex_home = root.join("codex_home");
        fs::create_dir_all(&codex_home).unwrap();

        let auth_a1 = make_auth("acct-A", "own-A", "a@example.com", "plus", "rt_A_v1");
        let auth_b = make_auth("acct-B", "own-B", "b@example.com", "plus", "rt_B_v1");
        let slot_a = inspect_auth_data(&auth_a1).unwrap().slot_id;
        let slot_b = inspect_auth_data(&auth_b).unwrap().slot_id;

        atomic_write_json(&codex_home.join("auth.json"), &auth_b).unwrap();
        let vault = VaultManager::new(Some(vault_dir), Some(codex_home.clone()), false).unwrap();
        vault.sync_current_auth_to_vault(false).unwrap();

        atomic_write_json(&codex_home.join("auth.json"), &auth_a1).unwrap();
        vault.sync_current_auth_to_vault(false).unwrap();

        // Codex rotates refresh_token in-place to rt_A_v2
        let auth_a2 = make_auth("acct-A", "own-A", "a@example.com", "plus", "rt_A_v2");
        atomic_write_json(&codex_home.join("auth.json"), &auth_a2).unwrap();

        vault.switch_to_account(&slot_b, true, false).unwrap();
        let live_b = read_json_value(&codex_home.join("auth.json")).unwrap();
        assert_eq!(live_b["tokens"]["refresh_token"], "rt_B_v1");

        vault.switch_to_account(&slot_a, false, false).unwrap();
        let live_a = read_json_value(&codex_home.join("auth.json")).unwrap();
        assert_eq!(live_a["tokens"]["refresh_token"], "rt_A_v2");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_quota_time_decay_and_selector() {
        let now = 1_800_000_000i64;
        let root = temp_dir("selector");
        let vault = VaultManager::new(Some(root.join("vault")), Some(root.join("codex_home")), false).unwrap();
        let mut state = vault.load_state();

        let specs = [
            ("acct-1", "own-1", "one@example.com", 98.0, now + 3600, 15.0, now + 86400),
            ("acct-2", "own-2", "two@example.com", 99.0, now - 60, 20.0, now + 86400),
            ("acct-3", "own-3", "three@example.com", 10.0, now + 3600, 99.0, now + 72000),
        ];
        let mut slot_2 = String::new();
        for (aid, oid, email, p_used, p_rst, s_used, s_rst) in specs {
            let auth = make_auth(aid, oid, email, "plus", "rt");
            let sid = inspect_auth_data(&auth).unwrap().slot_id;
            if aid == "acct-2" {
                slot_2 = sid.clone();
            }
            atomic_write_json(&vault.profile_auth_path(&sid), &auth).unwrap();
            let rec = AccountRecord {
                slot_id: sid.clone(),
                email: email.to_string(),
                label: aid.to_string(),
                plan_type: "plus".to_string(),
                primary: QuotaWindow {
                    used_percent: Some(p_used),
                    window_minutes: 300,
                    resets_at: Some(p_rst),
                },
                secondary: QuotaWindow {
                    used_percent: Some(s_used),
                    window_minutes: 10080,
                    resets_at: Some(s_rst),
                },
                ..AccountRecord::default()
            };
            state.accounts.insert(sid, rec);
        }
        vault.save_state(&state).unwrap();

        let (best, _) = vault.select_best_next_account(None, Some(now));
        assert_eq!(best.unwrap().slot_id, slot_2);

        let mut st2 = vault.load_state();
        let a2 = st2.accounts.get_mut(&slot_2).unwrap();
        a2.primary.used_percent = Some(100.0);
        a2.primary.resets_at = Some(now + 900);
        vault.save_state(&st2).unwrap();

        let (none_best, hint) = vault.select_best_next_account(None, Some(now));
        assert!(none_best.is_none());
        assert!(hint.contains("two@example.com"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_same_team_workspace_different_users_do_not_collide() {
        let root = temp_dir("same_ws");
        let codex_home = root.join("codex_home");
        fs::create_dir_all(&codex_home).unwrap();

        let shared_ws = "00000000-1111-2222-3333-444444444444";
        let user1 = make_auth(shared_ws, "ownerAlpha123456", "member1@example.com", "team", "rt1");
        let user2 = make_auth(shared_ws, "ownerBeta7890123", "member2@example.com", "team", "rt2");

        let m1 = inspect_auth_data(&user1).unwrap();
        let m2 = inspect_auth_data(&user2).unwrap();
        assert_ne!(m1.slot_id, m2.slot_id);

        let vault = VaultManager::new(Some(root.join("vault")), Some(codex_home), false).unwrap();
        let mut st = vault.load_state();
        vault.upsert_account_from_auth(&mut st, &user1, "", false).unwrap();
        vault.upsert_account_from_auth(&mut st, &user2, "", false).unwrap();
        vault.save_state(&st).unwrap();

        let list = vault.list_accounts();
        assert_eq!(list.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_legacy_vault_migration_recovers_both_accounts() {
        let root = temp_dir("migrate");
        let vault_dir = root.join("vault");
        let codex_home = root.join("codex_home");
        let shared_ws = "00000000-1111-2222-3333-444444444444";
        fs::create_dir_all(vault_dir.join("profiles").join(shared_ws)).unwrap();
        fs::create_dir_all(&codex_home).unwrap();

        let user1 = make_auth(shared_ws, "ownerAlpha123456", "member1@example.com", "team", "rt1");
        let user2 = make_auth(shared_ws, "ownerBeta7890123", "member2@example.com", "team", "rt2");

        // Legacy overwritten layout: live has user1, profiles/<shared_ws> has user2
        atomic_write_json(&codex_home.join("auth.json"), &user1).unwrap();
        atomic_write_json(
            &vault_dir.join("profiles").join(shared_ws).join("auth.json"),
            &user2,
        )
        .unwrap();

        let vault = VaultManager::new(Some(vault_dir), Some(codex_home), false).unwrap();
        let accounts = vault.list_accounts();
        assert_eq!(accounts.len(), 2);
        let emails: Vec<String> = accounts.into_iter().map(|a| a.email).collect();
        assert!(emails.contains(&"member1@example.com".to_string()));
        assert!(emails.contains(&"member2@example.com".to_string()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_passive_rollout_jsonl_reader() {
        let root = temp_dir("rollout");
        let codex_home = root.join("codex_home");
        let sess_dir = codex_home.join("sessions").join("2026").join("11").join("25");
        fs::create_dir_all(&sess_dir).unwrap();

        let auth = make_auth("acct-roll", "own-r", "roll@example.com", "plus", "rt");
        atomic_write_json(&codex_home.join("auth.json"), &auth).unwrap();

        let now_ts = now_epoch();
        let line1 = json!({"type": "session_meta", "payload": {"id": "1"}}).to_string();
        let line2 = json!({
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "primary": {"used_percent": 42.0, "window_minutes": 300, "resets_at": now_ts + 5000},
                    "secondary": {"used_percent": 17.0, "window_minutes": 10080, "resets_at": now_ts + 90000},
                    "plan_type": "plus"
                }
            }
        })
        .to_string();
        fs::write(sess_dir.join("rollout-test.jsonl"), format!("{line1}\n{line2}\n")).unwrap();

        let vault = VaultManager::new(Some(root.join("vault")), Some(codex_home), false).unwrap();
        let rec = vault.sync_current_auth_to_vault(false).unwrap().unwrap();
        assert_eq!(rec.primary.used_percent, Some(42.0));
        assert_eq!(rec.secondary.used_percent, Some(17.0));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_reconcile_recovers_orphaned_profile_missing_from_state() {
        let root = temp_dir("orphan_profile");
        let vault_dir = root.join("vault");
        let codex_home = root.join("codex_home");
        fs::create_dir_all(&codex_home).unwrap();

        let shared_ws = "00000000-1111-2222-3333-444444444444";
        let user1 = make_auth(shared_ws, "ownerAlpha123456", "one@example.com", "team", "rt1");
        let user2 = make_auth(shared_ws, "ownerBeta7890123", "two@example.com", "team", "rt2");
        let slot1 = inspect_auth_data(&user1).unwrap().slot_id;
        let slot2 = inspect_auth_data(&user2).unwrap().slot_id;

        // Write both profiles to disk, but state.json only knows about slot1.
        let vault1 = VaultManager::new(Some(vault_dir.clone()), Some(codex_home.clone()), false).unwrap();
        let mut st = vault1.load_state();
        vault1.upsert_account_from_auth(&mut st, &user1, "Acc1", false).unwrap();
        vault1.save_state(&st).unwrap();
        atomic_write_json(&vault1.profile_auth_path(&slot2), &user2).unwrap();

        // Reopening must recover slot2 from profiles/<slot2>/auth.json.
        let vault2 = VaultManager::new(Some(vault_dir), Some(codex_home), false).unwrap();
        let accounts = vault2.list_accounts();
        assert_eq!(accounts.len(), 2);
        let slots: Vec<String> = accounts.into_iter().map(|a| a.slot_id).collect();
        assert!(slots.contains(&slot1));
        assert!(slots.contains(&slot2));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_reconcile_preserves_existing_metadata_when_duplicate_dir_migrates() {
        let root = temp_dir("dup_meta");
        let vault_dir = root.join("vault");
        let codex_home = root.join("codex_home");
        fs::create_dir_all(&codex_home).unwrap();

        let shared_ws = "00000000-1111-2222-3333-444444444444";
        let user1 = make_auth(shared_ws, "ownerAlpha123456", "one@example.com", "team", "rt1");
        let slot1 = inspect_auth_data(&user1).unwrap().slot_id;

        let vault1 = VaultManager::new(Some(vault_dir.clone()), Some(codex_home.clone()), false).unwrap();
        let mut st = vault1.load_state();
        let mut rec = vault1.upsert_account_from_auth(&mut st, &user1, "CustomLabel", false).unwrap();
        rec.secondary.used_percent = Some(33.0);
        st.accounts.insert(slot1.clone(), rec);
        vault1.save_state(&st).unwrap();

        // Simulate a stale/corrupted duplicate folder holding user1's auth.json.
        atomic_write_json(&vault1.profile_auth_path("stale_other_slot"), &user1).unwrap();

        let vault2 = VaultManager::new(Some(vault_dir), Some(codex_home), false).unwrap();
        let restored = vault2.get_account(&slot1).unwrap();
        assert_eq!(restored.label, "CustomLabel");
        assert_eq!(restored.secondary.used_percent, Some(33.0));
        assert!(!vault2.profiles_dir.join("stale_other_slot").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_concurrent_state_mutations_do_not_drop_accounts() {
        let root = temp_dir("concurrent");
        let vault = VaultManager::new(Some(root.join("vault")), Some(root.join("codex_home")), false).unwrap();

        let shared_ws = "00000000-1111-2222-3333-444444444444";
        let mut slots = Vec::new();
        {
            let mut st = vault.load_state();
            for i in 0..5 {
                let auth = make_auth(
                    shared_ws,
                    &format!("ownerUser000000{i}"),
                    &format!("u{i}@example.com"),
                    "team",
                    &format!("rt{i}"),
                );
                let rec = vault
                    .upsert_account_from_auth(&mut st, &auth, &format!("Acc-{i}"), false)
                    .unwrap();
                slots.push(rec.slot_id);
            }
            vault.save_state(&st).unwrap();
        }

        let mut handles = Vec::new();
        for (idx, sid) in slots.iter().cloned().enumerate() {
            let v = vault.clone();
            handles.push(thread::spawn(move || {
                for step in 0..10 {
                    v.set_label(&sid, &format!("Acc-{idx}-{step}")).unwrap();
                    v.set_manual_cooldown(&sid, if step % 2 == 0 { 1.0 } else { 0.0 })
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let final_accounts = vault.list_accounts();
        assert_eq!(final_accounts.len(), 5);
        for (idx, sid) in slots.iter().enumerate() {
            let rec = vault.get_account(sid).unwrap();
            assert_eq!(rec.label, format!("Acc-{idx}-9"));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
