//! Bidirectional clipboard synchronization over the bulk channel (text +
//! images).
//!
//! Two loops run per peer connection:
//!  * **watch**: polls the local clipboard; on a genuine local change, sends it.
//!  * **apply**: receives remote clipboard messages and sets them locally.
//!
//! Echo suppression & concurrency:
//!  * A shared `ClipboardState` tracks the last seen text AND image separately
//!    (so copying an image that also has a fallback URL/filename text still
//!    syncs the image), plus a short post-apply grace window so OS color-space
//!    re-encoding on macOS/Windows never bounces an image back in a loop.
//!  * A shared `io_lock` serializes `arboard` calls between `watch` and `apply`
//!    so Windows `OpenClipboard` never fails from our own threads colliding.
//!  * `watch` exits cleanly as soon as the session disconnects (`alive == false`)
//!    or the outgoing channel closes, preventing leaked watcher threads across
//!    reconnects.

use std::borrow::Cow;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arboard::{Clipboard, ImageData};
use sharecursor_protocol::{BulkMsg, ClipboardData};

/// Keep raw RGBA clipboard payloads safely below `bulk::MAX_FRAME` (64 MiB)
/// so a huge multi-monitor screenshot never tears down the TCP bulk channel.
const MAX_IMAGE_RGBA_BYTES: usize = 56 * 1024 * 1024;

/// Shared echo-suppression & synchronization state for one peer session.
#[derive(Default)]
pub(crate) struct ClipboardState {
    last_text: Option<String>,
    last_image: Option<u64>,
    /// Ignore watcher reads briefly right after `apply()` writes the clipboard,
    /// because macOS/Windows may re-encode RGBA (premultiplied alpha / sRGB)
    /// and yield slightly different bytes on immediate read-back.
    suppress_until: Option<Instant>,
}

pub(crate) struct SharedClipboard {
    state: Mutex<ClipboardState>,
    io_lock: Mutex<()>,
}

pub(crate) type LastSeen = Arc<SharedClipboard>;

/// Convenience to build a fresh shared clipboard coordination state.
pub(crate) fn shared_last() -> LastSeen {
    Arc::new(SharedClipboard {
        state: Mutex::new(ClipboardState::default()),
        io_lock: Mutex::new(()),
    })
}

fn hash_image(width: u32, height: u32, rgba: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    width.hash(&mut h);
    height.hash(&mut h);
    rgba.hash(&mut h);
    h.finish()
}

/// Poll the local clipboard and forward genuine changes onto `out`.
/// Exits automatically when `alive` becomes `false` or `out` disconnects.
pub(crate) fn watch(out: Sender<BulkMsg>, shared: LastSeen, alive: Arc<AtomicBool>) {
    let mut clipboard = match Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "clipboard unavailable; sync disabled");
            return;
        }
    };

    // Seed initial clipboard contents so we don't blast stale pre-connection
    // clipboard data on connect.
    {
        let _io = shared.io_lock.lock().unwrap();
        let mut st = shared.state.lock().unwrap();
        if let Ok(img) = clipboard.get_image() {
            let w = img.width as u32;
            let h = img.height as u32;
            st.last_image = Some(hash_image(w, h, &img.bytes));
        }
        if let Ok(text) = clipboard.get_text() {
            if !text.is_empty() {
                st.last_text = Some(text);
            }
        }
    }

    while alive.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
        if !alive.load(Ordering::Relaxed) {
            break;
        }

        // Skip polling during the brief post-apply suppression window.
        if shared
            .state
            .lock()
            .unwrap()
            .suppress_until
            .is_some_and(|until| Instant::now() < until)
        {
            continue;
        }

        let msg_to_send = {
            let _io = shared.io_lock.lock().unwrap();

            // Check image FIRST: screenshots and copied web images often carry
            // both an image and a fallback filename/URL text on the clipboard.
            let mut outgoing = None;
            if let Ok(img) = clipboard.get_image() {
                let (w, h) = (img.width as u32, img.height as u32);
                let rgba = img.bytes.into_owned();
                let fp = hash_image(w, h, &rgba);
                let mut st = shared.state.lock().unwrap();
                if st.last_image != Some(fp) {
                    st.last_image = Some(fp);
                    if rgba.len() <= MAX_IMAGE_RGBA_BYTES {
                        tracing::info!(
                            width = w,
                            height = h,
                            bytes = rgba.len(),
                            "sending clipboard image"
                        );
                        outgoing = Some(BulkMsg::Clipboard(ClipboardData::Image {
                            width: w,
                            height: h,
                            rgba,
                        }));
                    } else {
                        tracing::warn!(
                            width = w,
                            height = h,
                            bytes = rgba.len(),
                            "clipboard image exceeds max frame size; skipping"
                        );
                    }
                }
            }

            if outgoing.is_none() {
                if let Ok(text) = clipboard.get_text() {
                    if !text.is_empty() {
                        let mut st = shared.state.lock().unwrap();
                        if st.last_text.as_deref() != Some(text.as_str()) {
                            st.last_text = Some(text.clone());
                            tracing::info!(len = text.len(), "sending clipboard text");
                            outgoing = Some(BulkMsg::Clipboard(ClipboardData::Text(text)));
                        }
                    }
                }
            }
            outgoing
        };

        if let Some(msg) = msg_to_send {
            if out.send(msg).is_err() {
                break;
            }
        }
    }
}

/// Apply remote clipboard messages arriving on `inbox` to the local clipboard.
pub(crate) fn apply(inbox: Receiver<ClipboardData>, shared: LastSeen) {
    let mut clipboard = match Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "clipboard unavailable; sync disabled");
            return;
        }
    };

    while let Ok(data) = inbox.recv() {
        let _io = shared.io_lock.lock().unwrap();
        match data {
            ClipboardData::Text(text) => {
                {
                    let mut st = shared.state.lock().unwrap();
                    st.last_text = Some(text.clone());
                    st.suppress_until = Some(Instant::now() + Duration::from_millis(600));
                }
                let mut ok = false;
                for attempt in 0..5 {
                    match clipboard.set_text(text.clone()) {
                        Ok(()) => {
                            ok = true;
                            tracing::info!(len = text.len(), "applied remote clipboard text");
                            break;
                        }
                        Err(e) => {
                            if attempt == 4 {
                                tracing::warn!(error = %e, "failed to set clipboard text");
                            } else {
                                std::thread::sleep(Duration::from_millis(30));
                            }
                        }
                    }
                }
                if !ok {
                    shared.state.lock().unwrap().suppress_until = None;
                }
            }
            ClipboardData::Image {
                width,
                height,
                rgba,
            } => {
                let fp = hash_image(width, height, &rgba);
                {
                    let mut st = shared.state.lock().unwrap();
                    st.last_image = Some(fp);
                    st.suppress_until = Some(Instant::now() + Duration::from_millis(1200));
                }
                let mut ok = false;
                for attempt in 0..5 {
                    let img = ImageData {
                        width: width as usize,
                        height: height as usize,
                        bytes: Cow::Borrowed(&rgba),
                    };
                    match clipboard.set_image(img) {
                        Ok(()) => {
                            ok = true;
                            // Re-hash what the OS actually stored so macOS/Windows
                            // RGBA re-encoding doesn't look like a new local copy.
                            if let Ok(readback) = clipboard.get_image() {
                                let rw = readback.width as u32;
                                let rh = readback.height as u32;
                                shared.state.lock().unwrap().last_image =
                                    Some(hash_image(rw, rh, &readback.bytes));
                            }
                            tracing::info!(
                                width,
                                height,
                                bytes = rgba.len(),
                                "applied remote clipboard image"
                            );
                            break;
                        }
                        Err(e) => {
                            if attempt == 4 {
                                tracing::warn!(error = %e, "failed to set clipboard image");
                            } else {
                                std::thread::sleep(Duration::from_millis(40));
                            }
                        }
                    }
                }
                if !ok {
                    shared.state.lock().unwrap().suppress_until = None;
                }
            }
        }
    }
}
