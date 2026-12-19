//! Pending-decision alerts outside the window.
//!
//! The core says on `/health` what waits for the owner; `AlertMemory::step` decides when to
//! alert and when to stop, and the three channels (taskbar flash, tray mark, Windows
//! notification) only carry that decision out. Nothing alerts without a real pending item.
//! Deciding (or expiring) ends the alert for good; focus only silences it while the window
//! is in front, so leaving it with an item undecided alerts once more.

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channels {
    pub flash: bool,
    pub tray: bool,
    pub toast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub ids: Vec<String>,
    pub text_pt: String,
    pub text_en: String,
    pub channels: Channels,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Nothing,
    Start,
    Stop,
}

#[derive(Default)]
pub struct AlertMemory {
    /// Items already announced since the window last was in front.
    announced: HashSet<String>,
    active: bool,
}

impl AlertMemory {
    /// One look at the world: which items wait now, is the window in front, and was it in
    /// front at any moment since the last look (a quick look-and-minimize counts as focus)?
    pub fn step(&mut self, ids: &[String], focused: bool, was_focused: bool) -> Action {
        if focused || was_focused {
            self.announced.clear();
        }
        let fresh = ids.iter().any(|id| !self.announced.contains(id));
        if ids.is_empty() || focused {
            self.announced.clear();
            if self.active {
                self.active = false;
                return Action::Stop;
            }
            return Action::Nothing;
        }
        self.announced = ids.iter().cloned().collect();
        if fresh {
            self.active = true;
            return Action::Start;
        }
        Action::Nothing
    }
}

pub fn parse_pending(resp: &str) -> Option<Pending> {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or(resp).trim();
    let val = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let ids = val
        .get("pending_ids")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let text = |lang: &str| {
        val.pointer(&format!("/pending_text/{lang}")).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let on = |name: &str| val.pointer(&format!("/alerts/{name}")).and_then(|v| v.as_bool()).unwrap_or(true);
    Some(Pending {
        ids,
        text_pt: text("pt"),
        text_en: text("en"),
        channels: Channels { flash: on("flash"), tray: on("tray"), toast: on("toast") },
    })
}

/// The tray icon with an amber dot in the lower right corner (RGBA in, RGBA out).
pub fn badge_rgba(rgba: &[u8], w: u32, h: u32) -> Vec<u8> {
    let mut out = rgba.to_vec();
    let r = (w.min(h) as f32) * 0.30;
    let (cx, cy) = (w as f32 - r - 0.5, h as f32 - r - 0.5);
    for y in 0..h {
        for x in 0..w {
            let d = ((x as f32 - cx).powi(2) + (y as f32 - cy).powi(2)).sqrt();
            let i = ((y * w + x) * 4) as usize;
            if i + 3 >= out.len() || d > r {
                continue;
            }
            // dark ring so the dot reads on any taskbar color
            let px = if d > r * 0.80 { [7, 7, 8, 255] } else { [255, 176, 32, 255] };
            out[i..i + 4].copy_from_slice(&px);
        }
    }
    out
}

/// Show (or, with an empty text, remove) the notification attached to our tray icon.
/// Windows 10/11 draws it as a toast; no registry entry or extra process is needed.
#[cfg(windows)]
pub fn tray_toast(hwnd: isize, title: &str, text: &str) -> bool {
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_INFO, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIM_MODIFY, NOTIFYICONDATAW,
    };
    fn put(dst: &mut [u16], s: &str) {
        let cap = dst.len() - 1;
        for (d, c) in dst[..cap].iter_mut().zip(s.encode_utf16()) {
            *d = c;
        }
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd as _;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
    put(&mut nid.szInfoTitle, title);
    put(&mut nid.szInfo, text);
    // The tray-icon crate numbers icons from 1 and this app creates a single one.
    (1..=4u32).any(|id| {
        nid.uID = id;
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 }
    })
}

#[cfg(not(windows))]
pub fn tray_toast(_hwnd: isize, _title: &str, _text: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pending item goes all the way to the Windows notification area.
    #[cfg(windows)]
    #[test]
    fn winsys_pending_item_fires_the_alert_on_a_real_tray_icon() {
        use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_ICON, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, LoadIconW, HWND_MESSAGE, IDI_APPLICATION,
        };
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<NOTIFYICONDATAW>(), 976, "the size Windows checks");
        let p = parse_pending(
            r#"{"pending_ids":["apr_1"],"pending_text":{"pt":"Teste do Gatehouse: pode ignorar"},"alerts":{}}"#,
        )
        .unwrap();
        assert_eq!(AlertMemory::default().step(&p.ids, false, false), Action::Start);
        assert!(p.channels.toast);
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        unsafe {
            let hwnd = CreateWindowExW(
                0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 0, 0, HWND_MESSAGE,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null(),
            );
            assert!(!hwnd.is_null());
            assert!(!tray_toast(hwnd as isize, "Gatehouse", &p.text_pt), "no icon yet: nothing to attach to");
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_ICON;
            nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            // A session without a taskbar (some CI machines) has nowhere to add the icon.
            let has_taskbar = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
            let fired = tray_toast(hwnd as isize, "Gatehouse", &p.text_pt);
            let cleared = tray_toast(hwnd as isize, "", "");
            Shell_NotifyIconW(NIM_DELETE, &nid);
            DestroyWindow(hwnd);
            assert_eq!((fired, cleared), (has_taskbar, has_taskbar));
            println!("taskbar present: {has_taskbar}");
        }
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn alert_starts_on_a_new_item_and_stops_when_decided_or_focused() {
        let mut m = AlertMemory::default();
        assert_eq!(m.step(&[], false, false), Action::Nothing, "nothing alerts without a pending item");
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Start);
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Nothing, "the same item alerts once");
        assert_eq!(m.step(&ids(&["a", "b"]), false, false), Action::Start, "a second item alerts again");
        assert_eq!(m.step(&ids(&["b"]), false, false), Action::Nothing, "deciding one does not re-alert the other");
        assert_eq!(m.step(&[], false, false), Action::Stop, "decided: stop");
        assert_eq!(m.step(&ids(&["c"]), false, false), Action::Start);
        assert_eq!(m.step(&ids(&["c"]), true, true), Action::Stop, "focused: stop");
    }

    #[test]
    fn minimizing_with_a_live_item_alerts_again_once_per_loss_of_focus() {
        let mut m = AlertMemory::default();
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Start, "pending");
        assert_eq!(m.step(&ids(&["a"]), true, true), Action::Stop, "focus silences");
        assert_eq!(m.step(&ids(&["a"]), true, true), Action::Nothing);
        assert_eq!(m.step(&ids(&["a"]), false, true), Action::Start, "minimized undecided: alert again");
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Nothing, "one toast per re-alert");
        assert_eq!(m.step(&ids(&["a"]), true, true), Action::Stop);
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Start, "and again on the next loss of focus");
        assert_eq!(m.step(&[], false, false), Action::Stop, "decided or expired");
        for focused in [true, false, true, false] {
            assert_eq!(m.step(&[], focused, focused), Action::Nothing, "silence for good");
        }
    }

    #[test]
    fn looking_and_minimizing_between_two_looks_still_alerts_again() {
        let mut m = AlertMemory::default();
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Start);
        assert_eq!(m.step(&ids(&["a"]), false, true), Action::Start, "Windows already stopped the flash on focus");
    }

    #[test]
    fn an_item_that_arrives_with_the_window_focused_alerts_only_when_focus_leaves() {
        let mut m = AlertMemory::default();
        assert_eq!(m.step(&ids(&["a"]), true, true), Action::Nothing);
        assert_eq!(m.step(&ids(&["a"]), false, false), Action::Start);
        let mut decided = AlertMemory::default();
        assert_eq!(decided.step(&ids(&["a"]), true, true), Action::Nothing);
        assert_eq!(decided.step(&[], false, true), Action::Nothing);
    }

    #[test]
    fn pending_is_read_from_health_and_channels_default_to_on() {
        let raw = "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true,\"pending_ids\":[\"apr_1\"],\"pending_text\":{\"pt\":\"oi\",\"en\":\"hi\"},\"alerts\":{\"toast\":false}}";
        let p = parse_pending(raw).unwrap();
        assert_eq!((p.ids, p.text_pt.as_str(), p.text_en.as_str()), (ids(&["apr_1"]), "oi", "hi"));
        assert_eq!(p.channels, Channels { flash: true, tray: true, toast: false });
        assert!(parse_pending("").is_none(), "a core that does not answer is not a pending item");
    }

    #[test]
    fn badge_marks_only_the_corner() {
        let out = badge_rgba(&[0u8; 32 * 32 * 4], 32, 32);
        assert_eq!(&out[0..4], &[0, 0, 0, 0]);
        let dot = ((22 * 32 + 22) * 4) as usize;
        assert_eq!(&out[dot..dot + 4], &[255, 176, 32, 255]);
    }
}
