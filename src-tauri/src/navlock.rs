//! One window, no "previous page".
//!
//! The window opens on the splash and then moves to the panel. WebView2 used to keep the
//! splash in its history, so the side button of the mouse went "back" to a screen with
//! nothing to click. Three layers, each enough on its own:
//! 1. the panel REPLACES the splash in the history (`replace_js`), so there is no page to go back to;
//! 2. back/forward from mouse and keyboard never reach the browser (`SCRIPT`, on every page load);
//! 3. the main window refuses any page that is not the panel (`allow`).

use std::sync::atomic::{AtomicBool, Ordering};

static PANEL_UP: AtomicBool = AtomicBool::new(false);

/// From here on the splash is behind us: the main window may not return to it.
pub fn panel_is_up() {
    PANEL_UP.store(true, Ordering::SeqCst);
}

/// Pages the main window may show. The login windows of other services have their own window.
pub fn allow(label: &str, url: &url::Url, panel_up: bool) -> bool {
    if label != "main" {
        return true;
    }
    if url.host_str() == Some("127.0.0.1") {
        let p = url.path();
        // the CSV of the registry is a download: it never becomes a page
        let csv = p == "/api/audit" && url.query() == Some("format=csv");
        return p == "/" || p == "/login" || p.starts_with("/ui/") || p == "/api/auth/bootstrap" || csv;
    }
    !panel_up && (url.host_str() == Some("tauri.localhost") || matches!(url.scheme(), "tauri" | "about"))
}

/// Opens the panel in place of the page on screen, without a history entry. `replace=1` asks
/// the core to finish the entrance from its own address, or the session cookie (SameSite=Strict)
/// would not travel and the window would stop at the key screen.
pub fn replace_js(bootstrap_url: &str) -> String {
    let url = format!("{bootstrap_url}&replace=1");
    format!("window.location.replace({})", serde_json::to_string(&url).unwrap_or_default())
}

/// Runs before the page's own scripts, on every load of our own pages.
pub const SCRIPT: &str = r#"
  if (!/^(127\.0\.0\.1|tauri\.localhost)$/.test(location.hostname)) return;
  var stop = function(e) { e.preventDefault(); e.stopImmediatePropagation(); };
  ['pointerdown', 'pointerup', 'mousedown', 'mouseup', 'auxclick'].forEach(function(t) {
    window.addEventListener(t, function(e) { if (e.button === 3 || e.button === 4) stop(e); }, true);
  });
  window.addEventListener('contextmenu', function(e) {
    var tag = (e.target && e.target.tagName || '').toLowerCase();
    if (tag !== 'input' && tag !== 'textarea') e.preventDefault();
  });
  window.addEventListener('keydown', function(e) {
    var k = (e.key || '').toLowerCase();
    if (/^browser(back|forward|home|refresh)$/.test(k) || (e.altKey && (k === 'arrowleft' || k === 'arrowright' || k === 'home'))) return stop(e);
    if (k === 'f5' || k === 'f12' || (e.ctrlKey && (k === 'r' || k === 'u')) || (e.ctrlKey && e.shiftKey && (k === 'i' || k === 'j'))) e.preventDefault();
  }, true);
"#;

pub fn plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("gh-navlock")
        .js_init_script(SCRIPT)
        .on_navigation(|webview, url| allow(webview.label(), url, PANEL_UP.load(Ordering::SeqCst)))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(label: &str, url: &str, up: bool) -> bool {
        allow(label, &url::Url::parse(url).unwrap(), up)
    }

    #[test]
    fn back_never_returns_to_the_splash_once_the_panel_is_up() {
        for splash in ["http://tauri.localhost/", "tauri://localhost/index.html", "about:blank"] {
            assert!(ok("main", splash, false), "the splash opens the app: {splash}");
            assert!(!ok("main", splash, true), "and is never shown again: {splash}");
        }
    }

    #[test]
    fn main_window_only_shows_screens_with_a_way_out() {
        for page in ["/", "/login", "/ui/index.html", "/api/auth/bootstrap?token=x", "/?n=1#home", "/api/audit?format=csv"] {
            assert!(ok("main", &format!("http://127.0.0.1:1934{page}"), true), "{page}");
        }
        for page in ["http://127.0.0.1:1934/api/state", "http://127.0.0.1:1934/oauth/authorize",
                     "http://127.0.0.1:1934/api/audit?format=json",
                     "https://example.com/", "file:///C:/x.html", "data:text/html,x"] {
            assert!(!ok("main", page, true), "{page}");
        }
        assert!(ok("tailscale-login", "https://login.tailscale.com/a/b", true), "the sign-in window browses freely");
    }

    #[test]
    fn panel_replaces_the_splash_and_every_page_load_blocks_the_side_buttons() {
        assert_eq!(replace_js("http://127.0.0.1:1934/a?t=\"x"), "window.location.replace(\"http://127.0.0.1:1934/a?t=\\\"x&replace=1\")");
        for piece in ["e.button === 3 || e.button === 4", "mouseup", "browser(back|forward", "arrowleft", "arrowright"] {
            assert!(SCRIPT.contains(piece), "{piece}");
        }
    }
}
