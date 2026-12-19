#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod i18n;
mod job;
mod navlock;
mod runtime;
mod update_verify;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::DialogExt;

const MIN_W: u32 = 960;
const MIN_H: u32 = 640;
const SHELL_VERSION: &str = env!("CARGO_PKG_VERSION");
const SHELL_PROFILE: &str = "core";
const TRAY_ID: &str = "main-tray";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    HideToTray,
    ShutdownQuit,
}

pub fn close_action_for(close_to_tray: bool) -> CloseAction {
    if close_to_tray {
        CloseAction::HideToTray
    } else {
        CloseAction::ShutdownQuit
    }
}

pub fn read_close_to_tray_opt(home: &std::path::Path) -> Option<bool> {
    let p = home.join("ui_state.json");
    let raw = std::fs::read_to_string(p).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    val.get("close_to_tray").and_then(|v| v.as_bool())
}

pub fn read_close_to_tray(home: &std::path::Path) -> bool {
    read_close_to_tray_opt(home).unwrap_or(false)
}

pub fn format_tray_status(running: bool, pending: usize) -> String {
    format_tray_status_in(i18n::en(), running, pending)
}

pub fn format_tray_status_in(en: bool, running: bool, pending: usize) -> String {
    match (en, running, pending) {
        (false, false, _) => "Parado".to_string(),
        (true, false, _) => "Stopped".to_string(),
        (false, true, 1) => "Ligado · 1 pendente".to_string(),
        (true, true, n) => format!("On · {n} pending"),
        (false, true, n) => format!("Ligado · {n} pendentes"),
    }
}

/// Tray menu items whose labels follow the panel language.
struct TrayItems {
    open: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

/// The panel tells the shell its language (tray and native dialogs).
#[tauri::command]
fn set_ui_lang(app: AppHandle, lang: String) {
    i18n::set(&lang);
    if let Some(items) = app.try_state::<TrayItems>() {
        let _ = items.open.set_text(i18n::l("Abrir Gatehouse", "Open Gatehouse"));
        let _ = items.quit.set_text(i18n::l("Sair", "Quit"));
    }
}

pub fn parse_health_snapshot(resp: &str) -> (bool, bool, usize) {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or(resp).trim();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        let net_up = resp.contains("\"network_running\": true") || resp.contains("\"network_running\":true");
        let ok = resp.contains("\"ok\": true") || resp.contains("\"ok\":true");
        return (ok, net_up, 0);
    };
    let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let net_up = val.get("network_running").and_then(|v| v.as_bool()).unwrap_or(false);
    let pending = val.get("pending_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    (ok, net_up, pending)
}

pub fn check_version_handshake(shell: &str, core: Option<&str>) -> Result<(), String> {
    let Some(cv) = core.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "Handshake de versão falhou: núcleo não informou versão (casca {shell})."
        ));
    };
    if cv != shell {
        return Err(format!(
            "Versão incompatível entre casca ({shell}) e núcleo ({cv}). Reinstale ou atualize o pacote completo."
        ));
    }
    Ok(())
}

pub fn check_profile_handshake(shell: &str, core: Option<&str>) -> Result<(), String> {
    let Some(cp) = core.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "Handshake de edição falhou: núcleo não informou edição (casca {shell})."
        ));
    };
    if cp != shell {
        return Err(format!(
            "Edição incompatível entre casca ({shell}) e núcleo ({cp}). Use o pacote correspondente à sua edição."
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WindowGeo {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
}

#[derive(Debug, Deserialize)]
struct CoreAnnouncement {
    port: u16,
    bootstrap_url: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    profile: Option<String>,
}

struct CoreState {
    child: Mutex<Option<Child>>,
    port: Mutex<u16>,
    bootstrap_url: Mutex<String>,
    close_to_tray: AtomicBool,
    /// The main window was in front at some moment since the last pending check.
    was_focused: AtomicBool,
    _job: job::WinJob,
}

fn gatehouse_home() -> PathBuf {
    if let Ok(override_dir) = std::env::var("GATEHOUSE_HOME") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".gatehouse")
}

fn geo_path() -> PathBuf {
    gatehouse_home().join("window.json")
}

fn load_geometry() -> Option<WindowGeo> {
    let raw = std::fs::read_to_string(geo_path()).ok()?;
    let mut g: WindowGeo = serde_json::from_str(&raw).ok()?;
    g.w = g.w.max(MIN_W);
    g.h = g.h.max(MIN_H);
    Some(g)
}

fn save_geometry(g: &WindowGeo) {
    let p = geo_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(s) = serde_json::to_string_pretty(g) {
        let _ = std::fs::write(p, s);
    }
}

/// Enforce true WebView2 alpha=0 transparency so CSS 12px
/// rounded corners compose directly over any light/dark desktop without an
/// opaque square WebView2 or DWM shadow backdrop behind the corners.
#[cfg(windows)]
fn apply_gatehouse_titlebar(win: &tauri::WebviewWindow) {
    let _ = win.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
}

#[cfg(not(windows))]
fn apply_gatehouse_titlebar(_win: &tauri::WebviewWindow) {}

/// Strictly validate Tailscale login URLs opened inside the embedded WebView2 window.
pub fn is_allowed_tailscale_login_url(raw: &str) -> bool {
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    if u.scheme() != "https" {
        return false;
    }
    matches!(
        u.host_str(),
        Some("login.tailscale.com") | Some("controlplane.tailscale.com")
    )
}

fn sha256_file_hex(path: &std::path::Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Apply a staged, SHA-256-verified update before booting the core.
fn maybe_apply_staged_update(home: &std::path::Path) {
    let pending_p = home.join("updates").join("pending_update.json");
    let Ok(raw) = std::fs::read_to_string(&pending_p) else {
        return;
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    if val.get("state").and_then(|s| s.as_str()) != Some("staged") {
        return;
    }
    if let Some(staged_prof) = val.get("profile").and_then(|s| s.as_str()) {
        if !staged_prof.eq_ignore_ascii_case(SHELL_PROFILE) {
            return;
        }
    }
    let Some(staged_s) = val.get("staged_exe").and_then(|s| s.as_str()) else {
        return;
    };
    let Some(target_s) = val.get("target_exe").and_then(|s| s.as_str()) else {
        return;
    };
    let staged = PathBuf::from(staged_s);
    let target = PathBuf::from(target_s);
    if !staged.is_file() || target_s.trim().is_empty() {
        return;
    }
    let Some(actual_sha) = sha256_file_hex(&staged) else {
        return;
    };
    let actual_size = std::fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
    // Re-verify the Ed25519 signature (embedded key), version and expiry
    // instead of trusting the SHA-256 written into pending_update.json.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let verdict = update_verify::embedded_key().and_then(|key| {
        update_verify::verify_staged(&val, &actual_sha, actual_size, now, SHELL_VERSION, SHELL_PROFILE, &key)
    });
    if let Err(reason) = verdict {
        val["state"] = serde_json::Value::String("rejected".into());
        val["reject_reason"] = serde_json::Value::String(reason);
        if let Ok(out) = serde_json::to_string_pretty(&val) {
            let tmp = pending_p.with_extension("json.tmp");
            if std::fs::write(&tmp, out).is_ok() {
                let _ = std::fs::rename(&tmp, &pending_p);
            }
        }
        return;
    }
    if target.exists() {
        let prev = target.with_extension("exe.prev");
        let _ = std::fs::remove_file(&prev);
        let _ = std::fs::rename(&target, &prev);
    }
    if std::fs::copy(&staged, &target).is_ok() {
        val["state"] = serde_json::Value::String("verifying".into());
        if let Ok(out) = serde_json::to_string_pretty(&val) {
            let _ = std::fs::write(&pending_p, out);
        }
    }
}

fn start_core() -> Result<(Child, u16, String), String> {
    let home = gatehouse_home();
    maybe_apply_staged_update(&home);
    if let Ok(exe) = std::env::current_exe() {
        std::env::set_var("GATEHOUSE_SHELL_EXE", exe);
    }
    let core_exe = runtime::ensure_core_binary(&home)?;
    let mut child = job::spawn_hidden(&core_exe, &["--core-mode", "--port", &navlock::PANEL_PORT.to_string()])
        .map_err(|e| format!("falha ao iniciar núcleo: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "stdout do núcleo indisponível".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("falha ao ler anúncio do núcleo: {e}"))?;
    let ann: CoreAnnouncement = serde_json::from_str(line.trim())
        .map_err(|e| format!("JSON inválido do núcleo ({line}): {e}"))?;
    if let Err(err) = check_version_handshake(SHELL_VERSION, ann.version.as_deref()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    if let Err(err) = check_profile_handshake(SHELL_PROFILE, ann.profile.as_deref()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    if ann.port != navlock::PANEL_PORT {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("o núcleo abriu na porta {}, que não é a do painel", ann.port));
    }
    Ok((child, ann.port, ann.bootstrap_url))
}

fn read_health(port: u16) -> String {
    let Ok(mut stream) = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(800),
    ) else {
        return String::new();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let req = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return String::new();
    }
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

fn probe_health(port: u16) -> (bool, bool, usize) {
    parse_health_snapshot(&read_health(port))
}

/// Carry out one alert decision on the three channels. With `pending` None
/// everything is switched off, whatever the settings say now.
fn apply_alert(app: &AppHandle, pending: Option<&alerts::Pending>) {
    if let Some(w) = app.get_webview_window("main") {
        let flash = pending.is_some_and(|p| p.channels.flash);
        let _ = w.request_user_attention(flash.then_some(tauri::UserAttentionType::Critical));
    }
    let Some(tray) = app.tray_by_id(TRAY_ID) else { return };
    if let Some(base) = app.default_window_icon() {
        let icon = if pending.is_some_and(|p| p.channels.tray) {
            tauri::image::Image::new_owned(
                alerts::badge_rgba(base.rgba(), base.width(), base.height()),
                base.width(),
                base.height(),
            )
        } else {
            base.clone()
        };
        let _ = tray.set_icon(Some(icon));
    }
    let text = match pending {
        Some(p) if p.channels.toast => if i18n::en() { p.text_en.clone() } else { p.text_pt.clone() },
        _ => String::new(),
    };
    let title = i18n::l("Gatehouse espera você", "Gatehouse is waiting for you");
    let _ = tray.with_inner_tray_icon(move |inner| alerts::tray_toast(inner.window_handle() as isize, title, &text));
}

fn probe_network_running(port: u16) -> bool {
    probe_health(port).1
}

fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn quit_app(app: &AppHandle, state: &CoreState) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_visible(false);
    }
    shutdown_core(state);
    app.exit(0);
}

fn shutdown_core(state: &CoreState) {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(mut c) = guard.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[tauri::command]
fn win_minimize(app: AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        w.minimize().map_err(|e| format!("Falha ao minimizar janela: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn win_toggle_maximize(app: AppHandle) -> Result<bool, String> {
    if let Some(w) = app.get_webview_window("main") {
        let is_max = w.is_maximized().unwrap_or(false);
        if is_max {
            w.unmaximize().map_err(|e| format!("Falha ao restaurar janela: {e}"))?;
        } else {
            w.maximize().map_err(|e| format!("Falha ao maximizar janela: {e}"))?;
        }
        let now_max = w.is_maximized().unwrap_or(!is_max);
        apply_gatehouse_titlebar(&w);
        let _ = w.eval(&format!(
            "document.body.classList.toggle('is-maximized', {});",
            if now_max { "true" } else { "false" }
        ));
        return Ok(now_max);
    }
    Ok(false)
}

#[tauri::command]
fn win_close(app: AppHandle) -> Result<(), String> {
    let state = app.state::<Arc<CoreState>>();
    let hide = read_close_to_tray_opt(&gatehouse_home())
        .unwrap_or_else(|| state.close_to_tray.load(Ordering::SeqCst));
    state.close_to_tray.store(hide, Ordering::SeqCst);
    match close_action_for(hide) {
        CloseAction::HideToTray => {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.hide();
            }
        }
        CloseAction::ShutdownQuit => {
            quit_app(&app, &state);
        }
    }
    Ok(())
}

#[tauri::command]
fn win_quit(app: AppHandle) -> Result<(), String> {
    let state = app.state::<Arc<CoreState>>();
    quit_app(&app, &state);
    Ok(())
}

#[tauri::command]
fn set_close_to_tray(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let state = app.state::<Arc<CoreState>>();
    state.close_to_tray.store(enabled, Ordering::SeqCst);
    Ok(enabled)
}

#[tauri::command]
fn win_start_drag(app: AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        w.start_dragging().map_err(|e| format!("Falha ao arrastar janela: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn win_is_maximized(app: AppHandle) -> Result<bool, String> {
    Ok(app
        .get_webview_window("main")
        .and_then(|w| w.is_maximized().ok())
        .unwrap_or(false))
}

/// Item 2: native folder picker owned by the Tauri shell (parented to the main
/// window, single taskbar icon, no ctypes/SHBrowseForFolderW in the core).
#[tauri::command]
async fn pick_folder(app: AppHandle, title: Option<String>) -> Result<Option<String>, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app_clone.dialog().file();
        if let Some(t) = title {
            if !t.trim().is_empty() {
                builder = builder.set_title(&t);
            }
        }
        if let Some(main_win) = app_clone.get_webview_window("main") {
            builder = builder.set_parent(&main_win);
        }
        Ok(builder.blocking_pick_folder().map(|p| p.to_string()))
    })
    .await
    .map_err(|e| format!("falha ao abrir seletor de pasta: {e}"))?
}

/// Native save dialog for versioned backup file (.ghbackup),
/// parented to the main window (single taskbar icon, zero console).
#[tauri::command]
async fn pick_backup_save_path(
    app: AppHandle,
    default_dir: Option<String>,
    default_name: Option<String>,
) -> Result<Option<String>, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app_clone
            .dialog()
            .file()
            .set_title(i18n::l("Salvar backup do Gatehouse", "Save Gatehouse backup"))
            .add_filter(i18n::l("Backup do Gatehouse", "Gatehouse backup"), &["ghbackup"]);
        if let Some(d) = default_dir {
            if !d.trim().is_empty() {
                let p = PathBuf::from(&d);
                if p.is_dir() {
                    builder = builder.set_directory(p);
                }
            }
        }
        if let Some(nm) = default_name {
            if !nm.trim().is_empty() {
                builder = builder.set_file_name(&nm);
            }
        }
        if let Some(main_win) = app_clone.get_webview_window("main") {
            builder = builder.set_parent(&main_win);
        }
        Ok(builder.blocking_save_file().map(|p| p.to_string()))
    })
    .await
    .map_err(|e| format!("falha ao abrir seletor de destino do backup: {e}"))?
}

/// Native open dialog to choose a .ghbackup file for restore.
#[tauri::command]
async fn pick_backup_open_file(
    app: AppHandle,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app_clone
            .dialog()
            .file()
            .set_title(i18n::l("Escolher backup do Gatehouse", "Choose Gatehouse backup"))
            .add_filter(i18n::l("Backup do Gatehouse", "Gatehouse backup"), &["ghbackup"]);
        if let Some(d) = default_dir {
            if !d.trim().is_empty() {
                let p = PathBuf::from(&d);
                if p.is_dir() {
                    builder = builder.set_directory(p);
                }
            }
        }
        if let Some(main_win) = app_clone.get_webview_window("main") {
            builder = builder.set_parent(&main_win);
        }
        Ok(builder.blocking_pick_file().map(|p| p.to_string()))
    })
    .await
    .map_err(|e| format!("falha ao abrir seletor de arquivo de backup: {e}"))?
}

pub fn poll_until_network_ready<FOpen, FProbe, FClose>(
    mut is_open: FOpen,
    mut probe_running: FProbe,
    mut on_ready: FClose,
    max_ticks: usize,
    tick_delay: Duration,
) -> bool
where
    FOpen: FnMut() -> bool,
    FProbe: FnMut() -> bool,
    FClose: FnMut(),
{
    for _ in 0..max_ticks {
        if !tick_delay.is_zero() {
            std::thread::sleep(tick_delay);
        }
        if !is_open() {
            return false;
        }
        if probe_running() {
            on_ready();
            return true;
        }
    }
    false
}

/// Items 1 & 2: embedded Tailscale login WebView2 window (async so it never
/// deadlocks the Windows WebView2 main thread), loads local loading/fallback
/// page first then navigates to Tailscale, closes cleanly on X / Alt+F4 and
/// auto-closes as soon as the node transitions to Running.
#[tauri::command]
async fn open_tailscale_login(app: AppHandle, url: String) -> Result<(), String> {
    if !is_allowed_tailscale_login_url(&url) {
        return Err("Endereço de login Tailscale inválido (GH-NET-01).".into());
    }
    if let Some(existing) = app.get_webview_window("tailscale-login") {
        let _ = existing.unminimize();
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    let state = app.state::<Arc<CoreState>>();
    let port = *state.port.lock().unwrap();
    let encoded: String = url::form_urlencoded::byte_serialize(url.as_bytes()).collect();
    let loader_url = format!("http://127.0.0.1:{port}/ui/ts-login.html?url={encoded}");
    let parsed = url::Url::parse(&loader_url).map_err(|e| format!("URL interna inválida (GH-NET-01): {e}"))?;

    let login_win = WebviewWindowBuilder::new(&app, "tailscale-login", WebviewUrl::External(parsed))
        .title(i18n::l("Entrar na rede — Gatehouse", "Sign in to the network — Gatehouse"))
        .inner_size(520.0, 720.0)
        .center()
        .resizable(true)
        .focused(true)
        .build()
        .map_err(|e| format!("Falha ao abrir janela de login (GH-NET-01): {e}"))?;
    apply_gatehouse_titlebar(&login_win);

    let app_clone = app.clone();
    std::thread::spawn(move || {
        poll_until_network_ready(
            || app_clone.get_webview_window("tailscale-login").is_some(),
            || probe_network_running(port),
            || {
                if let Some(lw) = app_clone.get_webview_window("tailscale-login") {
                    let _ = lw.destroy();
                }
                if let Some(main_win) = app_clone.get_webview_window("main") {
                    let _ = main_win.unminimize();
                    let _ = main_win.set_focus();
                    let _ = main_win.eval("window.dispatchEvent(new Event('gatehouse:net-ready'))");
                }
            },
            600,
            Duration::from_millis(800),
        );
    });
    Ok(())
}

fn main() {
    let win_job = job::WinJob::adopt_self().expect("JobObject init");
    i18n::init(&gatehouse_home());
    let initial_tray = read_close_to_tray(&gatehouse_home());
    let state = Arc::new(CoreState {
        child: Mutex::new(None),
        port: Mutex::new(navlock::PANEL_PORT),
        bootstrap_url: Mutex::new(String::new()),
        close_to_tray: AtomicBool::new(initial_tray),
        was_focused: AtomicBool::new(false),
        _job: win_job,
    });

    let state_setup = Arc::clone(&state);
    let state_exit = Arc::clone(&state);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(navlock::plugin())
        .manage(Arc::clone(&state))
        .invoke_handler(tauri::generate_handler![
            set_ui_lang,
            open_tailscale_login,
            pick_folder,
            pick_backup_save_path,
            pick_backup_open_file,
            win_minimize,
            win_toggle_maximize,
            win_close,
            win_quit,
            set_close_to_tray,
            win_start_drag,
            win_is_maximized
        ])
        .setup(move |app| {
            // Native tray icon (Open Gatehouse / On · N pending / Quit), in the panel language
            let status0 = format_tray_status(true, 0);
            let open_i = MenuItem::with_id(app, "open", i18n::l("Abrir Gatehouse", "Open Gatehouse"), true, None::<&str>)?;
            let status_i = MenuItem::with_id(app, "status", &status0, false, None::<&str>)?;
            let sep_i = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", i18n::l("Sair", "Quit"), true, None::<&str>)?;
            app.manage(TrayItems { open: open_i.clone(), quit: quit_i.clone() });
            let menu = Menu::with_items(app, &[&open_i, &status_i, &sep_i, &quit_i])?;
            let state_menu = Arc::clone(&state_setup);
            let _tray = TrayIconBuilder::with_id(TRAY_ID)
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip(format!("Gatehouse — {status0}"))
                .menu(&menu)
                .on_menu_event(move |app, ev| match ev.id.as_ref() {
                    "open" => show_main_window(app),
                    "quit" => quit_app(app, &state_menu),
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, .. } = ev {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            // Live tray status and pending alerts (reads local /health every second while the app is open)
            let tray_app = app.handle().clone();
            let tray_st = Arc::clone(&state_setup);
            let tray_status_item = status_i.clone();
            std::thread::spawn(move || {
                let mut last_txt = String::new();
                let mut memory = alerts::AlertMemory::default();
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let port = *tray_st.port.lock().unwrap();
                    let health = read_health(port);
                    let (ok, _, pending) = parse_health_snapshot(&health);
                    if let Some(waiting) = alerts::parse_pending(&health) {
                        let focused = tray_app
                            .get_webview_window("main")
                            .is_some_and(|w| w.is_focused().unwrap_or(false) && !w.is_minimized().unwrap_or(false));
                        let was_focused = tray_st.was_focused.swap(false, Ordering::SeqCst);
                        match memory.step(&waiting.ids, focused, was_focused) {
                            alerts::Action::Start => apply_alert(&tray_app, Some(&waiting)),
                            alerts::Action::Stop => apply_alert(&tray_app, None),
                            alerts::Action::Nothing => {}
                        }
                    }
                    let txt = format_tray_status(ok, pending);
                    if txt != last_txt {
                        let _ = tray_status_item.set_text(&txt);
                        if let Some(tr) = tray_app.tray_by_id(TRAY_ID) {
                            let _ = tr.set_tooltip(Some(&format!("Gatehouse — {txt}")));
                        }
                        last_txt = txt;
                    }
                }
            });

            // Restore saved geometry & paint exact Gatehouse #070708 titlebar
            if let Some(win) = app.get_webview_window("main") {
                apply_gatehouse_titlebar(&win);
                if let Some(g) = load_geometry() {
                    let _ = win.set_size(PhysicalSize::new(g.w, g.h));
                    let _ = win.set_position(PhysicalPosition::new(g.x, g.y));
                }
            }

            // Start Python core hidden inside our Job Object and navigate main WebView2
            let app_handle = app.handle().clone();
            let st = Arc::clone(&state_setup);
            std::thread::spawn(move || {
                match start_core() {
                    Ok((child, port, boot_url)) => {
                        *st.child.lock().unwrap() = Some(child);
                        *st.port.lock().unwrap() = port;
                        *st.bootstrap_url.lock().unwrap() = boot_url.clone();
                        if let Some(win) = app_handle.get_webview_window("main") {
                            if let Ok(u) = url::Url::parse(&boot_url) {
                                navlock::panel_is_up();
                                let _ = win.eval(navlock::replace_js(u.as_str()));
                                std::thread::sleep(Duration::from_millis(600));
                                if !win.url().is_ok_and(|c| navlock::is_panel(&c)) {
                                    let _ = win.navigate(u);
                                }
                                apply_gatehouse_titlebar(&win);
                            }
                        }
                    }
                    Err(err) => {
                        if let Some(win) = app_handle.get_webview_window("main") {
                            // Cause + next step, in the panel language (erro pelado é bloqueador)
                            let head = i18n::l("Falha ao iniciar o Gatehouse", "Gatehouse failed to start");
                            let next = i18n::l(
                                "Feche e abra o Gatehouse de novo. Se repetir, baixe o pacote completo pela página oficial de lançamentos no GitHub.",
                                "Close and open Gatehouse again. If it happens again, download the full package from the official releases page on GitHub.",
                            );
                            let js_str = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
                            let close = js_str(i18n::l("Fechar o Gatehouse", "Close Gatehouse"));
                            let (head, cause, next) = (js_str(head), js_str(&i18n::msg(&err)), js_str(next));
                            let _ = win.eval(&format!(
                                "document.body.innerHTML='<div style=\"color:#f0f0f4;font-family:sans-serif;padding:32px\"><h2></h2><p id=c></p><p id=n></p><button id=q style=\"padding:10px 18px\"></button></div>';\
                                 const q=document.getElementById('q');q.textContent={close};q.onclick=()=>window.__TAURI__.core.invoke('win_quit');\
                                 document.querySelector('h2').textContent={head};document.getElementById('c').textContent={cause};document.getElementById('n').textContent={next};"
                            ));
                        }
                    }
                }
            });

            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "tailscale-login" {
                if let WindowEvent::CloseRequested { .. } = event {
                    let _ = window.destroy();
                    if let Some(main_win) = window.app_handle().get_webview_window("main") {
                        let _ = main_win.set_focus();
                        let _ = main_win.eval("window.dispatchEvent(new Event('gatehouse:login-closed'))");
                    }
                }
                return;
            }
            if window.label() != "main" {
                return;
            }
            match event {
                WindowEvent::Focused(_) => state_exit.was_focused.store(true, Ordering::SeqCst),
                WindowEvent::Moved(_) | WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                    if let Some(w) = window.app_handle().get_webview_window("main") {
                        apply_gatehouse_titlebar(&w);
                        let is_max = w.is_maximized().unwrap_or(false);
                        let _ = w.eval(&format!(
                            "document.body.classList.toggle('is-maximized', {});",
                            if is_max { "true" } else { "false" }
                        ));
                    }
                    if let (Ok(pos), Ok(sz)) = (window.outer_position(), window.inner_size()) {
                        if sz.width >= MIN_W && sz.height >= MIN_H {
                            save_geometry(&WindowGeo {
                                x: pos.x,
                                y: pos.y,
                                w: sz.width,
                                h: sz.height,
                            });
                        }
                    }
                }
                WindowEvent::CloseRequested { api, .. } => {
                    let hide = read_close_to_tray_opt(&gatehouse_home())
                        .unwrap_or_else(|| state_exit.close_to_tray.load(Ordering::SeqCst));
                    state_exit.close_to_tray.store(hide, Ordering::SeqCst);
                    match close_action_for(hide) {
                        CloseAction::HideToTray => {
                            api.prevent_close();
                            let _ = window.hide();
                        }
                        CloseAction::ShutdownQuit => {
                            quit_app(window.app_handle(), &state_exit);
                        }
                    }
                }
                _ => {}
            }
        })
        .run(tauri::generate_context!())
        .expect("error running Gatehouse");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_login_url_validation() {
        assert!(is_allowed_tailscale_login_url("https://login.tailscale.com/a/abc123"));
        assert!(is_allowed_tailscale_login_url("https://controlplane.tailscale.com/a/xyz"));
        assert!(!is_allowed_tailscale_login_url("http://login.tailscale.com/a/abc"));
        assert!(!is_allowed_tailscale_login_url("https://evil.example/a/abc"));
        assert!(!is_allowed_tailscale_login_url("javascript:alert(1)"));
    }

    #[test]
    fn version_handshake_rejects_mismatch() {
        assert!(check_version_handshake("1.0.0", Some("1.0.0")).is_ok());
        assert!(check_version_handshake("1.0.0", Some("0.2.0")).is_err());
        assert!(check_version_handshake("1.0.0", None).is_err());
        assert!(check_version_handshake("1.0.0", Some("")).is_err());
    }

    #[test]
    fn profile_handshake_rejects_cross_profile() {
        assert!(check_profile_handshake("core", Some("core")).is_ok());
        assert!(check_profile_handshake("core", Some("other")).is_err());
        assert!(check_profile_handshake("other", Some("core")).is_err());
        assert!(check_profile_handshake("core", None).is_err());
    }

    #[test]
    fn login_window_auto_closes_when_node_running() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_srv = Arc::clone(&ready);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv_handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut req_buf = [0u8; 512];
                let _ = s.read(&mut req_buf);
                let n = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let running = ready_srv.load(Ordering::SeqCst);
                let body = format!("{{\"ok\":true,\"network_running\":{running}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                if running || n >= 5 {
                    break;
                }
            }
        });

        let closed = AtomicBool::new(false);
        let mut ticks = 0usize;
        let ok = poll_until_network_ready(
            || !closed.load(Ordering::SeqCst),
            || {
                ticks += 1;
                if ticks == 3 {
                    ready.store(true, Ordering::SeqCst);
                }
                probe_network_running(port)
            },
            || {
                closed.store(true, Ordering::SeqCst);
            },
            10,
            Duration::from_millis(5),
        );
        let _ = srv_handle.join();
        assert!(ok, "poll_until_network_ready should detect Running");
        assert!(closed.load(Ordering::SeqCst), "login window should auto-close when node reaches Running");
        assert_eq!(ticks, 3);
    }

    #[test]
    fn close_action_respects_close_to_tray_setting() {
        assert_eq!(close_action_for(false), CloseAction::ShutdownQuit);
        assert_eq!(close_action_for(true), CloseAction::HideToTray);
    }

    #[test]
    fn read_close_to_tray_defaults_false_and_reads_pref() {
        let tmp = std::env::temp_dir().join(format!("gh_tray_pref_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(!read_close_to_tray(&tmp), "default must be false (quit on close)");
        std::fs::write(tmp.join("ui_state.json"), r#"{"close_to_tray":true}"#).unwrap();
        assert!(read_close_to_tray(&tmp));
        std::fs::write(tmp.join("ui_state.json"), r#"{"close_to_tray":false}"#).unwrap();
        assert!(!read_close_to_tray(&tmp));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tray_status_formatting_and_health_parsing() {
        assert_eq!(format_tray_status(true, 0), "Ligado · 0 pendentes");
        assert_eq!(format_tray_status(true, 1), "Ligado · 1 pendente");
        assert_eq!(format_tray_status(true, 3), "Ligado · 3 pendentes");
        assert_eq!(format_tray_status(false, 2), "Parado");
        assert_eq!(format_tray_status_in(true, true, 1), "On · 1 pending");
        assert_eq!(format_tray_status_in(true, true, 3), "On · 3 pending");
        assert_eq!(format_tray_status_in(true, false, 0), "Stopped");
        let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"network_running\":true,\"pending_count\":2}";
        assert_eq!(parse_health_snapshot(raw), (true, true, 2));
    }
}
