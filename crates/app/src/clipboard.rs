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
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arboard::{Clipboard, ImageData};
use sharecursor_protocol::{BulkMsg, ClipboardData, ImageFormat};

/// Keep clipboard payloads safely below `bulk::MAX_FRAME` (64 MiB)
/// so a huge multi-monitor screenshot never tears down the TCP bulk channel.
const MAX_IMAGE_RGBA_BYTES: usize = 56 * 1024 * 1024;
const MAX_ENCODED_IMAGE_BYTES: usize = 32 * 1024 * 1024;
/// Raw RGBA images larger than this threshold are fast-PNG compressed before
/// sending over the wire (10x-40x smaller for desktop screenshots).
const COMPRESS_RGBA_THRESHOLD: usize = 256 * 1024;

/// Safety limits for automatic clipboard file sync (Cmd+C / Ctrl+C on files):
/// up to 20 regular files, at most 200 MiB each.
const MAX_CLIPBOARD_FILES: usize = 20;
const MAX_CLIPBOARD_FILE_BYTES: u64 = 200 * 1024 * 1024;

/// Remote clipboard item to apply locally.
pub(crate) enum Incoming {
    Data(ClipboardData),
    Files(Vec<PathBuf>),
}

/// macOS pasteboard helpers: `arboard 3.6` only checks `NSPasteboardTypeTIFF`,
/// missing `public.png` (`NSPasteboardTypePNG`) written by macOS screenshots
/// (Cmd+Ctrl+Shift+4), WeChat, Snipaste, Chrome, etc.
#[cfg(target_os = "macos")]
mod mac_pasteboard {
    use std::os::raw::{c_char, c_void};

    type Id = *mut c_void;
    type Sel = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;

    #[link(name = "objc", kind = "dylib")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            s: *const c_char,
            enc: u32,
        ) -> CFStringRef;
        fn CFRelease(cf: CFTypeRef);
        fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: isize) -> CFTypeRef;
        fn CFDataGetLength(the_data: CFTypeRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFTypeRef) -> *const u8;
    }

    #[link(name = "AppKit", kind = "framework")]
    extern "C" {}

    unsafe fn general_pasteboard() -> Id {
        let cls = objc_getClass(c"NSPasteboard".as_ptr());
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        let sel = sel_registerName(c"generalPasteboard".as_ptr());
        let f: unsafe extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const ());
        f(cls, sel)
    }

    /// Monotonic counter incremented by macOS whenever the pasteboard changes.
    pub fn change_count() -> Option<isize> {
        unsafe {
            let pb = general_pasteboard();
            if pb.is_null() {
                return None;
            }
            let sel = sel_registerName(c"changeCount".as_ptr());
            let f: unsafe extern "C" fn(Id, Sel) -> isize =
                std::mem::transmute(objc_msgSend as *const ());
            Some(f(pb, sel))
        }
    }

    /// Read raw encoded image bytes from `NSPasteboard` for the given UTI (e.g.
    /// `public.png`, `public.jpeg`) without decoding to RGBA.
    fn read_raw_type(uti: &std::ffi::CStr) -> Option<Vec<u8>> {
        unsafe {
            let pb = general_pasteboard();
            if pb.is_null() {
                return None;
            }
            let key = CFStringCreateWithCString(std::ptr::null(), uti.as_ptr(), 0);
            if key.is_null() {
                return None;
            }
            let sel = sel_registerName(c"dataForType:".as_ptr());
            let f: unsafe extern "C" fn(Id, Sel, CFStringRef) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let data = f(pb, sel, key);
            CFRelease(key);
            if data.is_null() {
                return None;
            }
            let len = CFDataGetLength(data as CFTypeRef);
            if len <= 0 {
                return None;
            }
            let ptr = CFDataGetBytePtr(data as CFTypeRef);
            if ptr.is_null() {
                return None;
            }
            Some(std::slice::from_raw_parts(ptr, len as usize).to_vec())
        }
    }

    /// Read raw PNG or JPEG bytes directly from `NSPasteboard` (zero decode!).
    pub fn read_encoded_image() -> Option<(super::ImageFormat, Vec<u8>)> {
        if let Some(bytes) = read_raw_type(c"public.png") {
            return Some((super::ImageFormat::Png, bytes));
        }
        if let Some(bytes) = read_raw_type(c"public.jpeg") {
            return Some((super::ImageFormat::Jpeg, bytes));
        }
        None
    }

    /// Write raw PNG or JPEG bytes to `NSPasteboard`.
    /// Also attaches `public.png` alongside `arboard`'s `public.tiff` when
    /// `add_encoded_image` is called, so apps expecting either PNG or TIFF
    /// paste cleanly.
    pub fn add_encoded_image(format: super::ImageFormat, bytes: &[u8]) -> bool {
        let uti = match format {
            super::ImageFormat::Png => c"public.png",
            super::ImageFormat::Jpeg => c"public.jpeg",
        };
        unsafe {
            let pb = general_pasteboard();
            if pb.is_null() {
                return false;
            }
            let key = CFStringCreateWithCString(std::ptr::null(), uti.as_ptr(), 0);
            if key.is_null() {
                return false;
            }
            let cf_data = CFDataCreate(std::ptr::null(), bytes.as_ptr(), bytes.len() as isize);
            if cf_data.is_null() {
                CFRelease(key);
                return false;
            }
            let set_sel = sel_registerName(c"setData:forType:".as_ptr());
            let set_fn: unsafe extern "C" fn(Id, Sel, CFTypeRef, CFStringRef) -> u8 =
                std::mem::transmute(objc_msgSend as *const ());
            let ok = set_fn(pb, set_sel, cf_data, key) != 0;
            CFRelease(cf_data);
            CFRelease(key);
            ok
        }
    }
}

/// Windows clipboard helpers:
///  * `sequence_number()` uses `GetClipboardSequenceNumber()` so we never call
///    `OpenClipboard` while idle (avoiding clipboard lock contention with
///    screenshot tools like Snipping Tool, Snipaste, WeChat, PixPin).
///  * `read_encoded_image()` reads registered `"PNG"` / `"image/png"` /
///    `"JFIF"` formats directly as compressed bytes — catching screenshot tools
///    whose clipboard format `arboard` (`CF_DIB`/`CF_DIBV5`) cannot decode.
#[cfg(target_os = "windows")]
mod win_clipboard {
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::HGLOBAL;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EnumClipboardFormats, GetClipboardData, GetClipboardFormatNameW,
        GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    fn reg_format(name: &str) -> u32 {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
    }

    pub fn sequence_number() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    /// Retry `OpenClipboard` briefly in case a screenshot tool still holds the
    /// clipboard lock right after incrementing the sequence number.
    fn open_with_retry() -> bool {
        for attempt in 0..6 {
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return true;
            }
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        false
    }

    fn read_registered(fmt: u32) -> Option<Vec<u8>> {
        if fmt == 0 {
            return None;
        }
        unsafe {
            if IsClipboardFormatAvailable(fmt) == 0 {
                return None;
            }
            if !open_with_retry() {
                return None;
            }
            let result = (|| {
                let handle = GetClipboardData(fmt);
                if handle.is_null() {
                    return None;
                }
                let hglobal = handle as HGLOBAL;
                let size = GlobalSize(hglobal);
                if size == 0 {
                    return None;
                }
                let ptr = GlobalLock(hglobal) as *const u8;
                if ptr.is_null() {
                    return None;
                }
                let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
                GlobalUnlock(hglobal);
                Some(bytes)
            })();
            CloseClipboard();
            result
        }
    }

    /// Read raw PNG or JPEG bytes directly from the Windows clipboard if a
    /// screenshot tool / browser placed a registered encoded format on it.
    pub fn read_encoded_image() -> Option<(super::ImageFormat, Vec<u8>)> {
        static FMT_PNG: OnceLock<u32> = OnceLock::new();
        static FMT_MIME_PNG: OnceLock<u32> = OnceLock::new();
        static FMT_JFIF: OnceLock<u32> = OnceLock::new();
        static FMT_MIME_JPEG: OnceLock<u32> = OnceLock::new();

        let png = *FMT_PNG.get_or_init(|| reg_format("PNG"));
        if let Some(bytes) = read_registered(png) {
            return Some((super::ImageFormat::Png, bytes));
        }
        let mime_png = *FMT_MIME_PNG.get_or_init(|| reg_format("image/png"));
        if let Some(bytes) = read_registered(mime_png) {
            return Some((super::ImageFormat::Png, bytes));
        }
        let jfif = *FMT_JFIF.get_or_init(|| reg_format("JFIF"));
        if let Some(bytes) = read_registered(jfif) {
            return Some((super::ImageFormat::Jpeg, bytes));
        }
        let mime_jpeg = *FMT_MIME_JPEG.get_or_init(|| reg_format("image/jpeg"));
        if let Some(bytes) = read_registered(mime_jpeg) {
            return Some((super::ImageFormat::Jpeg, bytes));
        }
        None
    }

    /// Enumerate clipboard format IDs/names for diagnostics when a clipboard
    /// change produced no readable payload. Returns `None` if `OpenClipboard`
    /// itself failed (meaning another app still holds the lock).
    pub fn list_formats() -> Option<Vec<String>> {
        if !open_with_retry() {
            return None;
        }
        let mut out = Vec::new();
        unsafe {
            let mut fmt = EnumClipboardFormats(0);
            while fmt != 0 && out.len() < 16 {
                let mut name_buf = [0u16; 64];
                let len =
                    GetClipboardFormatNameW(fmt, name_buf.as_mut_ptr(), name_buf.len() as i32);
                if len > 0 {
                    let s = String::from_utf16_lossy(&name_buf[..len as usize]);
                    out.push(format!("{fmt}:{s}"));
                } else {
                    out.push(format!("{fmt}"));
                }
                fmt = EnumClipboardFormats(fmt);
            }
            CloseClipboard();
        }
        Some(out)
    }
}

#[allow(dead_code)]
enum LocalImage {
    Encoded(ImageFormat, Vec<u8>),
    Raw(u32, u32, Vec<u8>),
}

fn read_clipboard_image(clipboard: &mut Clipboard) -> Option<LocalImage> {
    #[cfg(target_os = "macos")]
    if let Some((fmt, bytes)) = mac_pasteboard::read_encoded_image() {
        return Some(LocalImage::Encoded(fmt, bytes));
    }
    #[cfg(target_os = "windows")]
    if let Some((fmt, bytes)) = win_clipboard::read_encoded_image() {
        return Some(LocalImage::Encoded(fmt, bytes));
    }
    clipboard
        .get_image()
        .ok()
        .map(|img| LocalImage::Raw(img.width as u32, img.height as u32, img.bytes.into_owned()))
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

fn fast_encode_png(w: u32, h: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
    use image::ImageEncoder;
    let mut out = Vec::with_capacity((rgba.len() / 8).max(4096));
    let enc = PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::Sub);
    enc.write_image(rgba, w, h, image::ExtendedColorType::Rgba8)
        .ok()?;
    Some(out)
}

/// Halve width & height (2× box downsample) until the raw RGBA buffer fits
/// comfortably below `MAX_IMAGE_RGBA_BYTES` (e.g. 5K Retina screenshots).
fn fit_image_limit(mut w: u32, mut h: u32, mut rgba: Vec<u8>) -> (u32, u32, Vec<u8>) {
    while rgba.len() > MAX_IMAGE_RGBA_BYTES && w >= 2 && h >= 2 {
        let nw = w / 2;
        let nh = h / 2;
        let mut out = vec![0u8; (nw * nh * 4) as usize];
        for y in 0..nh {
            for x in 0..nw {
                let mut sum = [0u32; 4];
                for dy in 0..2 {
                    for dx in 0..2 {
                        let idx = (((y * 2 + dy) * w + (x * 2 + dx)) * 4) as usize;
                        for c in 0..4 {
                            sum[c] += rgba[idx + c] as u32;
                        }
                    }
                }
                let dst = ((y * nw + x) * 4) as usize;
                for c in 0..4 {
                    out[dst + c] = (sum[c] / 4) as u8;
                }
            }
        }
        w = nw;
        h = nh;
        rgba = out;
    }
    (w, h, rgba)
}

/// Shared echo-suppression & synchronization state for one peer session.
#[derive(Default)]
pub(crate) struct ClipboardState {
    last_text: Option<String>,
    last_image: Option<u64>,
    last_files: Option<Vec<PathBuf>>,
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
pub(crate) fn watch(out: SyncSender<BulkMsg>, shared: LastSeen, alive: Arc<AtomicBool>) {
    let mut clipboard = match Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "clipboard unavailable; sync disabled");
            return;
        }
    };

    // Seed initial clipboard contents so we don't blast stale pre-connection
    // clipboard data on connect.
    #[cfg(target_os = "macos")]
    let mut last_change_count = mac_pasteboard::change_count();
    #[cfg(target_os = "windows")]
    let mut last_seq_num = win_clipboard::sequence_number();
    {
        let _io = shared.io_lock.lock().unwrap();
        let mut st = shared.state.lock().unwrap();
        if let Ok(files) = clipboard.get().file_list() {
            if !files.is_empty() {
                st.last_files = Some(files);
            }
        }
        if let Some(img) = read_clipboard_image(&mut clipboard) {
            st.last_image = Some(match img {
                LocalImage::Encoded(_, bytes) => hash_bytes(&bytes),
                LocalImage::Raw(w, h, rgba) => hash_image(w, h, &rgba),
            });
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
            #[cfg(target_os = "macos")]
            {
                last_change_count = mac_pasteboard::change_count();
            }
            #[cfg(target_os = "windows")]
            {
                last_seq_num = win_clipboard::sequence_number();
            }
            continue;
        }

        // On macOS, skip decoding images/text entirely if NSPasteboard's
        // changeCount hasn't moved since our last poll.
        #[cfg(target_os = "macos")]
        {
            let cur = mac_pasteboard::change_count();
            if cur.is_some() && cur == last_change_count {
                continue;
            }
            last_change_count = cur;
        }

        // On Windows, skip OpenClipboard entirely when GetClipboardSequenceNumber
        // hasn't moved — avoids contending with screenshot tools on the clipboard.
        // Note: do NOT advance `last_seq_num` until after reading succeeds; if a
        // screenshot tool called EmptyClipboard and is still writing data, we
        // must retry on the next tick instead of skipping it forever.
        #[cfg(target_os = "windows")]
        let win_seq_now = {
            let cur = win_clipboard::sequence_number();
            if cur == last_seq_num {
                continue;
            }
            cur
        };

        enum Outgoing {
            Msg(BulkMsg),
            Files(Vec<PathBuf>),
        }

        let item_to_send = {
            let _io = shared.io_lock.lock().unwrap();

            // 1. Check copied files FIRST (Finder Cmd+C / Explorer Ctrl+C):
            //    copied files often also populate fallback text/icon entries.
            let mut outgoing = None;
            if let Ok(files) = clipboard.get().file_list() {
                if !files.is_empty() {
                    let mut st = shared.state.lock().unwrap();
                    if st.last_files.as_ref() != Some(&files) {
                        st.last_files = Some(files.clone());
                        let valid: Vec<PathBuf> = files
                            .into_iter()
                            .filter(|p| {
                                std::fs::metadata(p)
                                    .map(|m| m.is_file() && m.len() <= MAX_CLIPBOARD_FILE_BYTES)
                                    .unwrap_or(false)
                            })
                            .take(MAX_CLIPBOARD_FILES)
                            .collect();
                        if !valid.is_empty() {
                            outgoing = Some(Outgoing::Files(valid));
                        }
                    } else {
                        // Same file list still on clipboard; don't fall through
                        // to its fallback filename text.
                        #[cfg(target_os = "windows")]
                        {
                            last_seq_num = win_seq_now;
                        }
                        continue;
                    }
                }
            }

            // 2. Check image next: screenshots and copied web images often carry
            //    both an image and a fallback filename/URL text on the clipboard.
            if outgoing.is_none() {
                if let Some(img) = read_clipboard_image(&mut clipboard) {
                    match img {
                        LocalImage::Encoded(format, bytes) => {
                            let fp = hash_bytes(&bytes);
                            let mut st = shared.state.lock().unwrap();
                            if st.last_image != Some(fp) {
                                st.last_image = Some(fp);
                                if bytes.len() <= MAX_ENCODED_IMAGE_BYTES {
                                    tracing::info!(
                                        ?format,
                                        bytes = bytes.len(),
                                        "sending encoded clipboard image (zero-decode)"
                                    );
                                    outgoing = Some(Outgoing::Msg(BulkMsg::Clipboard(
                                        ClipboardData::EncodedImage { format, bytes },
                                    )));
                                } else {
                                    tracing::warn!(
                                        bytes = bytes.len(),
                                        "encoded clipboard image exceeds limit; skipping"
                                    );
                                }
                            }
                        }
                        LocalImage::Raw(w, h, rgba) => {
                            let fp = hash_image(w, h, &rgba);
                            let mut st = shared.state.lock().unwrap();
                            if st.last_image != Some(fp) {
                                st.last_image = Some(fp);
                                // Fast-PNG compress large raw RGBA screenshots
                                // (10x-40x smaller on the wire).
                                if rgba.len() > COMPRESS_RGBA_THRESHOLD {
                                    if let Some(png) = fast_encode_png(w, h, &rgba) {
                                        if png.len() <= MAX_ENCODED_IMAGE_BYTES {
                                            tracing::info!(
                                                width = w,
                                                height = h,
                                                raw_bytes = rgba.len(),
                                                png_bytes = png.len(),
                                                "sending fast-PNG clipboard image"
                                            );
                                            outgoing = Some(Outgoing::Msg(BulkMsg::Clipboard(
                                                ClipboardData::EncodedImage {
                                                    format: ImageFormat::Png,
                                                    bytes: png,
                                                },
                                            )));
                                        }
                                    }
                                }
                                if outgoing.is_none() {
                                    let (sw, sh, srgba) = fit_image_limit(w, h, rgba);
                                    if srgba.len() <= MAX_IMAGE_RGBA_BYTES {
                                        tracing::info!(
                                            width = sw,
                                            height = sh,
                                            bytes = srgba.len(),
                                            "sending clipboard image"
                                        );
                                        outgoing = Some(Outgoing::Msg(BulkMsg::Clipboard(
                                            ClipboardData::Image {
                                                width: sw,
                                                height: sh,
                                                rgba: srgba,
                                            },
                                        )));
                                    } else {
                                        tracing::warn!(
                                            width = sw,
                                            height = sh,
                                            bytes = srgba.len(),
                                            "clipboard image exceeds max frame size; skipping"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Finally check plain text.
            if outgoing.is_none() {
                if let Ok(text) = clipboard.get_text() {
                    if !text.is_empty() {
                        let mut st = shared.state.lock().unwrap();
                        if st.last_text.as_deref() != Some(text.as_str()) {
                            st.last_text = Some(text.clone());
                            tracing::info!(len = text.len(), "sending clipboard text");
                            outgoing =
                                Some(Outgoing::Msg(BulkMsg::Clipboard(ClipboardData::Text(text))));
                        }
                    }
                }
            }
            outgoing
        };

        match item_to_send {
            Some(Outgoing::Msg(msg)) => {
                #[cfg(target_os = "windows")]
                {
                    last_seq_num = win_seq_now;
                }
                if out.send(msg).is_err() {
                    break;
                }
            }
            Some(Outgoing::Files(paths)) => {
                #[cfg(target_os = "windows")]
                {
                    last_seq_num = win_seq_now;
                }
                for p in paths {
                    if let Err(e) = crate::filexfer::stream_file(&p, &out) {
                        tracing::warn!(path = %p.display(), error = %e, "failed to send clipboard file");
                        if e.to_string().contains("closed") {
                            return;
                        }
                    }
                }
            }
            None => {
                #[cfg(target_os = "windows")]
                {
                    // Only mark this sequence number handled if we can actually
                    // open the clipboard and see its formats; if OpenClipboard
                    // failed (screenshot tool still holds the lock), retry next tick.
                    if let Some(formats) = win_clipboard::list_formats() {
                        if !formats.is_empty() {
                            tracing::info!(
                                ?formats,
                                "windows clipboard changed; no new payload sent"
                            );
                            last_seq_num = win_seq_now;
                        }
                    }
                }
            }
        }
    }
}

/// Apply remote clipboard messages arriving on `inbox` to the local clipboard.
pub(crate) fn apply(inbox: Receiver<Incoming>, shared: LastSeen) {
    let mut clipboard = match Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "clipboard unavailable; sync disabled");
            return;
        }
    };

    while let Ok(item) = inbox.recv() {
        let _io = shared.io_lock.lock().unwrap();
        match item {
            Incoming::Data(ClipboardData::Text(text)) => {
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
            Incoming::Data(ClipboardData::Image {
                width,
                height,
                rgba,
            }) => {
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
                            // On non-macOS, re-hash what the OS stored so RGBA
                            // re-encoding doesn't look like a new local copy.
                            // (macOS skips this via NSPasteboard changeCount +
                            // post-apply suppression window.)
                            #[cfg(not(target_os = "macos"))]
                            if let Some(LocalImage::Raw(rw, rh, rrgba)) =
                                read_clipboard_image(&mut clipboard)
                            {
                                shared.state.lock().unwrap().last_image =
                                    Some(hash_image(rw, rh, &rrgba));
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
            Incoming::Data(ClipboardData::EncodedImage { format, bytes }) => {
                let fp = hash_bytes(&bytes);
                {
                    let mut st = shared.state.lock().unwrap();
                    st.last_image = Some(fp);
                    st.suppress_until = Some(Instant::now() + Duration::from_millis(1200));
                }
                let img_fmt = match format {
                    ImageFormat::Png => image::ImageFormat::Png,
                    ImageFormat::Jpeg => image::ImageFormat::Jpeg,
                };
                let mut ok = false;
                if let Ok(decoded) = image::load_from_memory_with_format(&bytes, img_fmt) {
                    let rgba = decoded.into_rgba8();
                    let (width, height) = rgba.dimensions();
                    let raw = rgba.into_raw();
                    for attempt in 0..5 {
                        let img = ImageData {
                            width: width as usize,
                            height: height as usize,
                            bytes: Cow::Borrowed(&raw),
                        };
                        match clipboard.set_image(img) {
                            Ok(()) => {
                                ok = true;
                                // On macOS, also attach the original PNG/JPEG bytes
                                // alongside arboard's TIFF so apps expecting either
                                // `public.png` or `public.tiff` paste seamlessly.
                                #[cfg(target_os = "macos")]
                                {
                                    mac_pasteboard::add_encoded_image(format, &bytes);
                                }
                                #[cfg(not(target_os = "macos"))]
                                if let Some(LocalImage::Raw(rw, rh, rrgba)) =
                                    read_clipboard_image(&mut clipboard)
                                {
                                    shared.state.lock().unwrap().last_image =
                                        Some(hash_image(rw, rh, &rrgba));
                                }
                                tracing::info!(
                                    ?format,
                                    width,
                                    height,
                                    bytes = bytes.len(),
                                    "applied remote encoded clipboard image"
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
                } else {
                    tracing::warn!(?format, "failed to decode remote clipboard image");
                }
                if !ok {
                    shared.state.lock().unwrap().suppress_until = None;
                }
            }
            Incoming::Files(paths) => {
                {
                    let mut st = shared.state.lock().unwrap();
                    st.last_files = Some(paths.clone());
                    st.suppress_until = Some(Instant::now() + Duration::from_millis(1500));
                }
                let mut ok = false;
                for attempt in 0..5 {
                    match clipboard.set().file_list(&paths) {
                        Ok(()) => {
                            ok = true;
                            if let Ok(readback) = clipboard.get().file_list() {
                                shared.state.lock().unwrap().last_files = Some(readback);
                            }
                            tracing::info!(count = paths.len(), "applied remote clipboard files");
                            break;
                        }
                        Err(e) => {
                            if attempt == 4 {
                                tracing::warn!(error = %e, "failed to set clipboard files");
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
