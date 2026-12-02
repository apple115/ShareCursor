//! Client-side input injection using `enigo`.
//!
//! Requires Accessibility permission on macOS and runs best on the UI thread.

use enigo::{Axis, Button as EButton, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};
use sharecursor_protocol::{InputEvent, MouseButton};

use crate::edge::DisplayRect;
use crate::keymap;

/// Query the main display size (width, height) in the OS coordinate space.
pub fn main_display_size() -> anyhow::Result<(u32, u32)> {
    let enigo = Enigo::new(&Settings::default())
        .map_err(|e| anyhow::anyhow!("failed to init display query: {e:?}"))?;
    let (w, h) = enigo
        .main_display()
        .map_err(|e| anyhow::anyhow!("main_display: {e:?}"))?;
    Ok((w.max(1) as u32, h.max(1) as u32))
}

/// Enumerate all active physical displays in OS virtual-desktop coordinates.
/// Main display is sorted first. Falls back to `main_display_size()` if
/// platform enumeration is unavailable.
pub fn all_displays() -> Vec<DisplayRect> {
    #[cfg(target_os = "macos")]
    {
        let list = macos_displays();
        if !list.is_empty() {
            return list;
        }
    }
    #[cfg(target_os = "windows")]
    {
        let list = windows_displays();
        if !list.is_empty() {
            return list;
        }
    }
    let (w, h) = main_display_size().unwrap_or((1920, 1080));
    vec![DisplayRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
        is_main: true,
    }]
}

#[cfg(target_os = "macos")]
fn macos_displays() -> Vec<DisplayRect> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGGetActiveDisplayList(max_displays: u32, active: *mut u32, count: *mut u32) -> i32;
        fn CGDisplayBounds(display: u32) -> CGRect;
    }

    let mut ids = [0u32; 16];
    let mut count = 0u32;
    let err = unsafe { CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) };
    if err != 0 || count == 0 {
        return Vec::new();
    }
    let main_id = unsafe { CGMainDisplayID() };
    let mut out = Vec::with_capacity(count as usize);
    for &id in &ids[..count.min(ids.len() as u32) as usize] {
        let b = unsafe { CGDisplayBounds(id) };
        let w = b.size.width.round().max(1.0) as u32;
        let h = b.size.height.round().max(1.0) as u32;
        out.push(DisplayRect {
            x: b.origin.x.round() as i32,
            y: b.origin.y.round() as i32,
            width: w,
            height: h,
            is_main: id == main_id,
        });
    }
    // Put the main display first for predictable UI labelling.
    out.sort_by_key(|d| (!d.is_main, d.x, d.y));
    out
}

#[cfg(target_os = "windows")]
fn windows_displays() -> Vec<DisplayRect> {
    use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };
    const MONITORINFOF_PRIMARY: u32 = 1;

    unsafe extern "system" fn callback(
        hmon: HMONITOR,
        _hdc: HDC,
        _lprect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let list = &mut *(data as *mut Vec<DisplayRect>);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(hmon, &mut info) != 0 {
            let r = info.rcMonitor;
            let w = (r.right - r.left).max(1) as u32;
            let h = (r.bottom - r.top).max(1) as u32;
            list.push(DisplayRect {
                x: r.left,
                y: r.top,
                width: w,
                height: h,
                is_main: (info.dwFlags & MONITORINFOF_PRIMARY) != 0,
            });
        }
        1
    }

    let mut out: Vec<DisplayRect> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(callback),
            &mut out as *mut Vec<DisplayRect> as LPARAM,
        );
    }
    out.sort_by_key(|d| (!d.is_main, d.x, d.y));
    out
}

pub struct Injector {
    enigo: Enigo,
}

impl Injector {
    pub fn new() -> anyhow::Result<Self> {
        let enigo = Enigo::new(&Settings::default())
            .map_err(|e| anyhow::anyhow!("failed to init input injector: {e:?}"))?;
        Ok(Self { enigo })
    }

    /// Warp the cursor to an absolute screen position (used when control enters
    /// this machine, so the pointer appears where it crossed over).
    pub fn move_to(&mut self, x: i32, y: i32) -> anyhow::Result<()> {
        self.enigo
            .move_mouse(x, y, Coordinate::Abs)
            .map_err(|e| anyhow::anyhow!("move_to: {e:?}"))?;
        Ok(())
    }

    /// Apply one input event locally.
    pub fn apply(&mut self, ev: InputEvent) -> anyhow::Result<()> {
        match ev {
            InputEvent::MouseMove { dx, dy } => {
                self.enigo
                    .move_mouse(dx, dy, Coordinate::Rel)
                    .map_err(|e| anyhow::anyhow!("move_mouse: {e:?}"))?;
            }
            InputEvent::MouseButton { button, pressed } => {
                let b = to_enigo_button(button);
                let dir = if pressed {
                    Direction::Press
                } else {
                    Direction::Release
                };
                self.enigo
                    .button(b, dir)
                    .map_err(|e| anyhow::anyhow!("button: {e:?}"))?;
            }
            InputEvent::Scroll { dx, dy } => {
                if dy.abs() >= 1.0 {
                    self.enigo
                        .scroll(-(dy as i32), Axis::Vertical)
                        .map_err(|e| anyhow::anyhow!("scroll v: {e:?}"))?;
                }
                if dx.abs() >= 1.0 {
                    self.enigo
                        .scroll(dx as i32, Axis::Horizontal)
                        .map_err(|e| anyhow::anyhow!("scroll h: {e:?}"))?;
                }
            }
            InputEvent::Key { key, pressed } => {
                // Cross-platform modifier swap (standard KVM behaviour): the
                // Mac's Cmd acts as Ctrl on Windows (Cmd+C → Ctrl+C, and NOT
                // Win+C — which used to pop Copilot), and the PC's Ctrl acts as
                // Cmd on macOS (Ctrl+C → Cmd+C).
                #[cfg(target_os = "windows")]
                let key = match key {
                    sharecursor_protocol::Key::LMeta => sharecursor_protocol::Key::LCtrl,
                    sharecursor_protocol::Key::RMeta => sharecursor_protocol::Key::RCtrl,
                    k => k,
                };
                #[cfg(target_os = "macos")]
                let key = match key {
                    sharecursor_protocol::Key::LCtrl => sharecursor_protocol::Key::LMeta,
                    sharecursor_protocol::Key::RCtrl => sharecursor_protocol::Key::RMeta,
                    k => k,
                };
                if let Some(k) = keymap::to_enigo(key) {
                    let dir = if pressed {
                        Direction::Press
                    } else {
                        Direction::Release
                    };
                    self.enigo
                        .key(k, dir)
                        .map_err(|e| anyhow::anyhow!("key: {e:?}"))?;
                }
            }
        }
        Ok(())
    }
}

fn to_enigo_button(b: MouseButton) -> EButton {
    match b {
        MouseButton::Left => EButton::Left,
        MouseButton::Right => EButton::Right,
        MouseButton::Middle => EButton::Middle,
        MouseButton::Other(0) => EButton::Back,
        MouseButton::Other(_) => EButton::Forward,
    }
}
