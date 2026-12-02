//! Shared runtime connection status persisted to `status.toml` and pushed to
//! in-process observers (e.g. the menu-bar / system-tray UI).
//!
//! Because `sharecursor settings` runs as a separate GUI process, persisting a
//! tiny `status.toml` alongside `config.toml` lets the Settings window display
//! real-time connection state, peer IP/resolution, and actionable errors
//! (such as missing macOS Accessibility permission or pairing-code mismatch).

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::Config;

/// High-level connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnState {
    Pairing,
    Connected,
    Disconnected,
    Error,
}

/// Snapshot of the background daemon's connection state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub state: ConnState,
    #[serde(default)]
    pub peer_name: Option<String>,
    #[serde(default)]
    pub peer_ip: Option<String>,
    #[serde(default)]
    pub peer_screen: Option<(u32, u32)>,
    pub message: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub updated_at_secs: u64,
}

type Observer = Box<dyn Fn(&RuntimeStatus) + Send + Sync>;

static OBSERVER: OnceLock<Mutex<Option<Observer>>> = OnceLock::new();

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Default path for the runtime status file (`status.toml` next to `config.toml`).
pub fn status_path() -> PathBuf {
    Config::default_path().with_file_name("status.toml")
}

/// Register an in-process observer (used by `tray.rs` to update the menu bar
/// immediately whenever connection state changes).
#[allow(dead_code)]
pub fn set_observer(f: impl Fn(&RuntimeStatus) + Send + Sync + 'static) {
    let slot = OBSERVER.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap() = Some(Box::new(f));
}

/// Publish a new status snapshot: notifies the in-process observer and writes
/// `status.toml` best-effort so the Settings window can read it.
#[allow(dead_code)]
pub fn publish(mut status: RuntimeStatus) {
    status.pid = std::process::id();
    status.updated_at_secs = now_secs();

    if let Some(slot) = OBSERVER.get() {
        if let Some(cb) = slot.lock().unwrap().as_ref() {
            cb(&status);
        }
    }

    let path = status_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(toml_str) = toml::to_string(&status) {
        let _ = std::fs::write(path, toml_str);
    }
}

#[allow(dead_code)]
pub fn publish_pairing(msg: impl Into<String>) {
    publish(RuntimeStatus {
        state: ConnState::Pairing,
        peer_name: None,
        peer_ip: None,
        peer_screen: None,
        message: msg.into(),
        pid: 0,
        updated_at_secs: 0,
    });
}

#[allow(dead_code)]
pub fn publish_connected(
    peer_name: Option<String>,
    peer_ip: Option<String>,
    peer_screen: Option<(u32, u32)>,
) {
    let who = peer_name
        .as_deref()
        .or(peer_ip.as_deref())
        .unwrap_or("peer");
    let message = match (&peer_name, &peer_ip) {
        (Some(n), Some(ip)) if !ip.is_empty() => format!("Connected to {n} ({ip})"),
        _ => format!("Connected to {who}"),
    };
    publish(RuntimeStatus {
        state: ConnState::Connected,
        peer_name,
        peer_ip,
        peer_screen,
        message,
        pid: 0,
        updated_at_secs: 0,
    });
}

#[allow(dead_code)]
pub fn publish_error(msg: impl Into<String>) {
    publish(RuntimeStatus {
        state: ConnState::Error,
        peer_name: None,
        peer_ip: None,
        peer_screen: None,
        message: msg.into(),
        pid: 0,
        updated_at_secs: 0,
    });
}

#[allow(dead_code)]
pub fn publish_disconnected(msg: impl Into<String>) {
    publish(RuntimeStatus {
        state: ConnState::Disconnected,
        peer_name: None,
        peer_ip: None,
        peer_screen: None,
        message: msg.into(),
        pid: 0,
        updated_at_secs: 0,
    });
}

/// Load the last published status if it was updated within `max_age_secs`.
#[allow(dead_code)]
pub fn load_fresh(max_age_secs: u64) -> Option<RuntimeStatus> {
    let text = std::fs::read_to_string(status_path()).ok()?;
    let st: RuntimeStatus = toml::from_str(&text).ok()?;
    let age = now_secs().saturating_sub(st.updated_at_secs);
    if age <= max_age_secs {
        Some(st)
    } else {
        None
    }
}

impl RuntimeStatus {
    /// Short single-line label for the menu-bar / system-tray status item.
    #[allow(dead_code)]
    pub fn tray_label(&self) -> String {
        match self.state {
            ConnState::Connected => {
                let who = self
                    .peer_name
                    .as_deref()
                    .or(self.peer_ip.as_deref())
                    .unwrap_or("peer");
                match (&self.peer_name, &self.peer_ip) {
                    (Some(n), Some(ip)) if !ip.is_empty() => format!("● Connected — {n} ({ip})"),
                    _ => format!("● Connected — {who}"),
                }
            }
            ConnState::Pairing => format!("○ {}", self.message),
            ConnState::Disconnected => format!("○ {}", self.message),
            ConnState::Error => format!("⚠ {}", self.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrips_through_toml() {
        let st = RuntimeStatus {
            state: ConnState::Connected,
            peer_name: Some("windows".into()),
            peer_ip: Some("192.168.1.159".into()),
            peer_screen: Some((1920, 1080)),
            message: "Connected to windows (192.168.1.159)".into(),
            pid: 1234,
            updated_at_secs: 1_700_000_000,
        };
        let s = toml::to_string(&st).unwrap();
        let back: RuntimeStatus = toml::from_str(&s).unwrap();
        assert_eq!(back, st);
        assert_eq!(back.tray_label(), "● Connected — windows (192.168.1.159)");
    }
}
