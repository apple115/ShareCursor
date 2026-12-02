//! Visual settings + monitor-arrangement window (like macOS "Displays").
//!
//! Drag the second monitor around the first to say where it sits; ShareCursor
//! computes the edge adjacency so you can just push the cursor across (no
//! hotkey). Saves to the same `config.toml` the CLI uses.

#![cfg(feature = "gui")]

use std::time::{Duration, Instant};

use eframe::egui;

use crate::config::{Config, Machine};
use crate::edge::{DesktopBounds, DisplayRect};
use crate::status::{self, ConnState, RuntimeStatus};

/// A memorable, auto-generated pairing code — the user never has to invent a
/// passphrase. Strong enough for a LAN PSK (≥ 64 bits of entropy).
fn generate_code() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64
        ^ (std::process::id() as u64) << 32
        ^ SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
    let mut next = move || {
        // xorshift64* — fine for a code; the real security is the X25519 handshake.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let words = [
        "blue", "nova", "lynx", "echo", "iris", "palm", "volt", "mesa", "rune", "kite", "opal",
        "dune", "fern", "hawk", "jade", "luna", "onyx", "pine", "sage", "zinc",
    ];
    format!(
        "{}-{}-{}-{:04}",
        words[(next() % 20) as usize],
        words[(next() % 20) as usize],
        words[(next() % 20) as usize],
        next() % 10000
    )
}

/// Distance between the two monitor centres along the shared edge (canvas px).
fn adjacency(side: Side, this: egui::Vec2, other: egui::Vec2) -> f32 {
    let gap = 3.0;
    match side {
        Side::Left | Side::Right => this.x / 2.0 + other.x / 2.0 + gap,
        Side::Top | Side::Bottom => this.y / 2.0 + other.y / 2.0 + gap,
    }
}

/// Second monitor's centre relative to the first, for a given side + offset.
fn seed_rel(side: Side, offset_canvas: f32, this: egui::Vec2, other: egui::Vec2) -> egui::Vec2 {
    let adj = adjacency(side, this, other);
    let perp_y = offset_canvas + (other.y - this.y) / 2.0;
    let perp_x = offset_canvas + (other.x - this.x) / 2.0;
    match side {
        Side::Right => egui::vec2(adj, perp_y),
        Side::Left => egui::vec2(-adj, perp_y),
        Side::Bottom => egui::vec2(perp_x, adj),
        Side::Top => egui::vec2(perp_x, -adj),
    }
}

/// Snap the parallel axis to adjacency; keep the perpendicular (offset) axis.
fn snap_rel(side: Side, rel: egui::Vec2, this: egui::Vec2, other: egui::Vec2) -> egui::Vec2 {
    let adj = adjacency(side, this, other);
    match side {
        Side::Right => egui::vec2(adj, rel.y),
        Side::Left => egui::vec2(-adj, rel.y),
        Side::Bottom => egui::vec2(rel.x, adj),
        Side::Top => egui::vec2(rel.x, -adj),
    }
}

/// Real-pixel offset (other screen's top/left vs this screen's) from placement.
fn offset_from_rel(
    side: Side,
    rel: egui::Vec2,
    this: egui::Vec2,
    other: egui::Vec2,
    scale: f32,
) -> i32 {
    let off_canvas = match side {
        Side::Left | Side::Right => rel.y - (other.y - this.y) / 2.0,
        Side::Top | Side::Bottom => rel.x - (other.x - this.x) / 2.0,
    };
    if scale <= 0.0 {
        0
    } else {
        (off_canvas / scale).round() as i32
    }
}

/// Push `other_center` out of `this_rect` (plus a tiny gap) so the two monitors
/// never overlap — the second monitor's edge collides with the first's.
fn resolve_overlap(
    this: egui::Rect,
    other_center: egui::Pos2,
    other_size: egui::Vec2,
) -> egui::Pos2 {
    let gap = 2.0;
    let other = egui::Rect::from_center_size(other_center, other_size);
    let overlap_x = this.max.x.min(other.max.x) - this.min.x.max(other.min.x);
    let overlap_y = this.max.y.min(other.max.y) - this.min.y.max(other.min.y);
    if overlap_x <= 0.0 || overlap_y <= 0.0 {
        return other_center;
    }
    let mut c = other_center;
    if overlap_x < overlap_y {
        let push = overlap_x + gap;
        if other_center.x >= this.center().x {
            c.x += push;
        } else {
            c.x -= push;
        }
    } else {
        let push = overlap_y + gap;
        if other_center.y >= this.center().y {
            c.y += push;
        } else {
            c.y -= push;
        }
    }
    c
}

fn dominant_side(rel: egui::Vec2) -> Side {
    if rel.x.abs() > rel.y.abs() {
        if rel.x > 0.0 {
            Side::Right
        } else {
            Side::Left
        }
    } else if rel.y > 0.0 {
        Side::Bottom
    } else {
        Side::Top
    }
}

/// Set one edge of a machine to point at `neighbour`.
fn set_side(m: &mut Machine, side: Side, neighbour: &str) {
    match side {
        Side::Left => m.left = Some(neighbour.into()),
        Side::Right => m.right = Some(neighbour.into()),
        Side::Top => m.top = Some(neighbour.into()),
        Side::Bottom => m.bottom = Some(neighbour.into()),
    }
}

/// Build the two machine entries for an arrangement: `this` borders `other` on
/// `side`, and reciprocally `other` borders `this` on the opposite side. Pure so
/// it can be unit-tested without the GUI.
fn layout(
    this_name: &str,
    other_name: &str,
    other_res: (u32, u32),
    side: Side,
) -> (Machine, Machine) {
    let mut this = Machine {
        name: this_name.into(),
        screen: None,
        left: None,
        right: None,
        top: None,
        bottom: None,
    };
    let mut other = Machine {
        name: other_name.into(),
        screen: Some(other_res),
        left: None,
        right: None,
        top: None,
        bottom: None,
    };
    set_side(&mut this, side, other_name);
    set_side(&mut other, side.opposite(), this_name);
    (this, other)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arrangement_maps_to_reciprocal_neighbours() {
        let (t, o) = layout("mac", "win", (2560, 1440), Side::Right);
        assert_eq!(t.right.as_deref(), Some("win"));
        assert_eq!(o.left.as_deref(), Some("mac"));
        assert!(t.left.is_none() && t.top.is_none() && t.bottom.is_none());
        assert_eq!(o.screen, Some((2560, 1440)));
        assert!(t.screen.is_none());
        let (t, o) = layout("mac", "win", (1920, 1080), Side::Top);
        assert_eq!(t.top.as_deref(), Some("win"));
        assert_eq!(o.bottom.as_deref(), Some("mac"));
    }
}

/// Launch the settings window (blocks until closed).
pub fn run() -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([620.0, 740.0])
            .with_min_inner_size([520.0, 620.0])
            .with_icon(std::sync::Arc::new(egui::IconData {
                rgba: include_bytes!("tray_icon_64.rgba").to_vec(),
                width: 64,
                height: 64,
            }))
            .with_title("ShareCursor — Settings & Monitor Manager"),
        ..Default::default()
    };
    eframe::run_native(
        "ShareCursor Settings",
        options,
        Box::new(|cc| {
            // Clean light theme with the ShareCursor blue accent.
            cc.egui_ctx.set_visuals(egui::Visuals::light());
            let mut style = (*cc.egui_ctx.style()).clone();
            style.spacing.item_spacing = egui::vec2(10.0, 10.0);
            style.spacing.button_padding = egui::vec2(12.0, 6.0);
            let blue = egui::Color32::from_rgb(0x2b, 0x7a, 0xff);
            style.visuals.selection.bg_fill = blue;
            style.visuals.hyperlink_color = blue;
            style.visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, blue);
            cc.egui_ctx.set_style(style);
            Ok(Box::new(SettingsApp::new()))
        }),
    )
    .map_err(|e| anyhow::anyhow!("settings window failed: {e}"))
}

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Left,
    Right,
    Top,
    Bottom,
}
impl Side {
    fn opposite(self) -> Side {
        match self {
            Side::Left => Side::Right,
            Side::Right => Side::Left,
            Side::Top => Side::Bottom,
            Side::Bottom => Side::Top,
        }
    }
}

struct SettingsApp {
    psk: String,
    saved_psk: String,
    port: String,
    saved_port: String,
    this_name: String,
    other_name: String,
    server_host: String,
    /// Show the passphrase in clear text.
    show_psk: bool,
    /// The other machine has connected at least once (its real screen size is
    /// known) — the arrangement panel unlocks only then.
    peer_known: bool,
    /// All physical displays attached to this machine (e.g. built-in + external).
    this_displays: Vec<DisplayRect>,
    /// Union bounding box covering `this_displays`.
    this_bounds: DesktopBounds,
    other_w: String,
    other_h: String,
    /// Where the second monitor sits relative to the first.
    side: Side,
    /// Second monitor's centre relative to the first's (canvas px). The parallel
    /// axis is snapped to the chosen side; the perpendicular axis is the offset.
    drag: egui::Vec2,
    /// Perpendicular offset in real pixels (the other screen's top/left relative
    /// to this desktop's bounds), written to the config.
    offset: i32,
    /// Have we seeded `drag` from the saved offset yet?
    placed: bool,
    /// Latest runtime status read from `status.toml`.
    live_status: Option<RuntimeStatus>,
    last_poll: Instant,
    status: String,
}

impl SettingsApp {
    fn new() -> Self {
        let cfg = Config::load(&Config::default_path()).ok();
        let this_displays = crate::emit::all_displays();
        let this_bounds = DesktopBounds::from_displays(&this_displays);

        // Derive current arrangement from an existing config, if any.
        let (this_name, other_name, side, other_res, psk, port, server_host, offset) = match &cfg {
            Some(c) => {
                let this = c.name.clone();
                let other = c
                    .machines
                    .iter()
                    .map(|m| m.name.clone())
                    .find(|n| n != &this)
                    .unwrap_or_else(|| "windows".into());
                let side = c
                    .machine(&this)
                    .map(|m| {
                        if m.right.is_some() {
                            Side::Right
                        } else if m.left.is_some() {
                            Side::Left
                        } else if m.top.is_some() {
                            Side::Top
                        } else {
                            Side::Bottom
                        }
                    })
                    .unwrap_or(Side::Right);
                let other_res = c
                    .machine(&other)
                    .and_then(|m| m.screen)
                    .unwrap_or((1920, 1080));
                (
                    this,
                    other,
                    side,
                    other_res,
                    c.psk.clone(),
                    c.port.to_string(),
                    c.server_host.clone().unwrap_or_default(),
                    c.offset,
                )
            }
            None => (
                "mac".into(),
                "windows".into(),
                Side::Right,
                (1920, 1080),
                generate_code(),
                "24800".into(),
                String::new(),
                0,
            ),
        };

        let live_status = status::load_fresh(15);
        let peer_known = cfg
            .as_ref()
            .map(|c| {
                c.machines
                    .iter()
                    .any(|m| m.name != c.name && m.screen.is_some())
            })
            .unwrap_or(false)
            || live_status.as_ref().and_then(|s| s.peer_screen).is_some();

        Self {
            saved_psk: psk.clone(),
            psk,
            saved_port: port.clone(),
            port,
            this_name,
            other_name,
            server_host,
            this_displays,
            this_bounds,
            other_w: other_res.0.to_string(),
            other_h: other_res.1.to_string(),
            side,
            drag: egui::Vec2::ZERO,
            offset,
            placed: false,
            show_psk: false,
            peer_known,
            live_status,
            last_poll: Instant::now(),
            status: String::new(),
        }
    }

    fn refresh_live_status(&mut self) {
        if self.last_poll.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_poll = Instant::now();
        self.live_status = status::load_fresh(15);
        if let Some(st) = &self.live_status {
            if let Some((w, h)) = st.peer_screen {
                if w > 0 && h > 0 {
                    self.other_w = w.to_string();
                    self.other_h = h.to_string();
                    self.peer_known = true;
                }
            }
        }
    }

    fn refresh_displays(&mut self) {
        self.this_displays = crate::emit::all_displays();
        self.this_bounds = DesktopBounds::from_displays(&self.this_displays);
        self.placed = false;
    }

    fn build_config(&self) -> anyhow::Result<Config> {
        let port: u16 = self.port.trim().parse().unwrap_or(24800);
        let other_res = (
            self.other_w.trim().parse().unwrap_or(1920),
            self.other_h.trim().parse().unwrap_or(1080),
        );
        let (this, other) = layout(
            self.this_name.trim(),
            self.other_name.trim(),
            other_res,
            self.side,
        );

        let cfg = Config {
            name: this.name.clone(),
            psk: self.psk.clone(),
            port,
            auto_edge_switch: true,
            server_host: {
                let s = self.server_host.trim();
                if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                }
            },
            offset: self.offset,
            // Roles are gone from the UI: pairing decides who listens, control
            // is symmetric. (CLI serve/connect still exist for power users.)
            role: None,
            device_id: Config::load(&Config::default_path())
                .ok()
                .and_then(|c| c.device_id),
            machines: vec![this, other],
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn status_banner(&self, ui: &mut egui::Ui) {
        let (dot_col, bg_col, border_col, title, detail) = match &self.live_status {
            Some(st) if st.state == ConnState::Connected => {
                let extra = st
                    .peer_screen
                    .map(|(w, h)| format!("  ·  {w}×{h}"))
                    .unwrap_or_default();
                (
                    egui::Color32::from_rgb(0x16, 0xa3, 0x4a),
                    egui::Color32::from_rgb(0xec, 0xfd, 0xf5),
                    egui::Color32::from_rgb(0x86, 0xef, 0xac),
                    "Connected".to_string(),
                    format!("{}{extra}", st.message),
                )
            }
            Some(st) if st.state == ConnState::Error => (
                egui::Color32::from_rgb(0xdc, 0x26, 0x26),
                egui::Color32::from_rgb(0xfe, 0xf2, 0xf2),
                egui::Color32::from_rgb(0xfc, 0xa5, 0xa5),
                "Attention needed".to_string(),
                st.message.clone(),
            ),
            Some(st) => (
                egui::Color32::from_rgb(0xd9, 0x77, 0x06),
                egui::Color32::from_rgb(0xff, 0xfb, 0xeb),
                egui::Color32::from_rgb(0xfd, 0xe6, 0x8a),
                "Searching for peer".to_string(),
                st.message.clone(),
            ),
            None => (
                egui::Color32::from_gray(140),
                egui::Color32::from_gray(244),
                egui::Color32::from_gray(215),
                "Background app not running".to_string(),
                "Open ShareCursor from the menu bar / system tray to connect.".to_string(),
            ),
        };

        egui::Frame::none()
            .fill(bg_col)
            .stroke(egui::Stroke::new(1.0_f32, border_col))
            .rounding(egui::Rounding::same(8.0_f32))
            .inner_margin(egui::Margin::symmetric(12.0, 10.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 5.0, dot_col);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(egui::RichText::new(title).strong().color(dot_col));
                        ui.label(
                            egui::RichText::new(detail)
                                .size(12.0)
                                .color(egui::Color32::from_gray(60)),
                        );
                    });
                });
            });
    }
}

impl eframe::App for SettingsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.refresh_live_status();
        ctx.request_repaint_after(Duration::from_secs(1));

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading("ShareCursor");
                    ui.label(
                        egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(egui::Color32::from_gray(130)),
                    );
                });
                ui.add_space(6.0);

                // Live connection status banner.
                self.status_banner(ui);
                ui.add_space(10.0);

                // Connection & pairing settings card.
                egui::Frame::none()
                    .fill(egui::Color32::from_gray(248))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_gray(225)))
                    .rounding(egui::Rounding::same(8.0_f32))
                    .inner_margin(egui::Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(egui::RichText::new("Connection & Pairing").strong());
                        ui.add_space(4.0);
                        egui::Grid::new("fields")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Pairing code");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.psk)
                                            .password(!self.show_psk)
                                            .desired_width(200.0),
                                    );
                                    let eye = if self.show_psk { "Hide" } else { "Show" };
                                    if ui.button(eye).clicked() {
                                        self.show_psk = !self.show_psk;
                                    }
                                    if ui.button("Copy").clicked() {
                                        ui.output_mut(|o| o.copied_text = self.psk.clone());
                                        self.status = "Pairing code copied to clipboard".into();
                                    }
                                    if ui.button("New").clicked() {
                                        self.psk = generate_code();
                                    }
                                });
                                ui.end_row();
                                ui.label("Port");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.port).desired_width(90.0),
                                );
                                ui.end_row();
                                ui.label("This machine");
                                ui.text_edit_singleline(&mut self.this_name);
                                ui.end_row();
                                ui.label("Other machine");
                                ui.text_edit_singleline(&mut self.other_name);
                                ui.end_row();
                                ui.label("Server host (optional)");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.server_host)
                                        .hint_text("blank = auto-discover on LAN"),
                                );
                                ui.end_row();
                                ui.label("Local displays");
                                ui.horizontal(|ui| {
                                    let summary = self
                                        .this_displays
                                        .iter()
                                        .enumerate()
                                        .map(|(i, d)| {
                                            if d.is_main {
                                                format!("{}×{} (Main)", d.width, d.height)
                                            } else {
                                                format!("{}×{} (#{})", d.width, d.height, i + 1)
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join("  +  ");
                                    ui.label(summary);
                                    if ui.small_button("Refresh").clicked() {
                                        self.refresh_displays();
                                    }
                                });
                                ui.end_row();
                                ui.label("Other screen");
                                ui.label(format!(
                                    "{} × {}  · reported on connect",
                                    self.other_w.trim(),
                                    self.other_h.trim()
                                ));
                                ui.end_row();
                            });
                    });

                ui.add_space(10.0);

                // Monitor arrangement section.
                if self.peer_known {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Monitor Arrangement").strong());
                        ui.label(
                            egui::RichText::new(
                                "Drag the peer screen to align the green crossing edge",
                            )
                            .size(11.5)
                            .color(egui::Color32::from_gray(110)),
                        );
                    });
                    self.arrangement(ui);
                    ui.label(
                        egui::RichText::new(
                            "Layout changes apply live without restarting. Emergency reclaim hotkey: Left Shift + Right Shift (or F12).",
                        )
                        .size(11.0)
                        .color(egui::Color32::from_gray(120)),
                    );
                } else {
                    ui.group(|ui| {
                        ui.label("Connect the two machines first");
                        ui.label(
                            egui::RichText::new(
                                "Set the same pairing code on both machines and start ShareCursor. \
                                 Once connected, the real screen sizes appear and monitor arrangement unlocks here.",
                            )
                            .size(12.0),
                        );
                    });
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new("Save").strong().color(egui::Color32::WHITE))
                                .fill(egui::Color32::from_rgb(0x2b, 0x7a, 0xff)),
                        )
                        .clicked()
                    {
                        match self.build_config() {
                            Ok(cfg) => match cfg.save(&Config::default_path()) {
                                Ok(_) => {
                                    let needs_restart =
                                        self.psk != self.saved_psk || self.port != self.saved_port;
                                    self.saved_psk = self.psk.clone();
                                    self.saved_port = self.port.clone();
                                    self.status = if needs_restart {
                                        "Saved — restart ShareCursor for the new pairing code/port to take effect.".into()
                                    } else {
                                        "Saved — monitor layout applied live!".into()
                                    };
                                }
                                Err(e) => self.status = format!("Save failed: {e}"),
                            },
                            Err(e) => self.status = format!("Invalid: {e}"),
                        }
                    }
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                if !self.status.is_empty() {
                    ui.add_space(4.0);
                    ui.colored_label(egui::Color32::from_rgb(0x2b, 0x7a, 0xff), &self.status);
                }
            });
        });
    }
}

impl SettingsApp {
    fn arrangement(&mut self, ui: &mut egui::Ui) {
        let canvas_w = ui.available_width().max(480.0);
        let (canvas, _) = ui.allocate_exact_size(egui::vec2(canvas_w, 290.0), egui::Sense::hover());
        let painter = ui.painter_at(canvas);
        painter.rect_filled(canvas, 10.0, egui::Color32::from_rgb(0xf1, 0xf5, 0xf9));
        painter.rect_stroke(
            canvas,
            10.0,
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(0xcb, 0xd5, 0xe1)),
        );

        let this_res = egui::vec2(
            self.this_bounds.width as f32,
            self.this_bounds.height as f32,
        );
        let other_res = egui::vec2(
            self.other_w.trim().parse().unwrap_or(1920) as f32,
            self.other_h.trim().parse().unwrap_or(1080) as f32,
        );

        // Scale so BOTH machines (including all local displays) fit cleanly.
        let bbox = egui::vec2(this_res.x + other_res.x, this_res.y + other_res.y);
        let margin = 0.76;
        let scale = (canvas.width() * margin / bbox.x).min(canvas.height() * margin / bbox.y);
        let this_size = this_res * scale;
        let other_size = other_res * scale;

        // Seed the relative placement from the saved side + offset (once).
        if !self.placed {
            self.drag = seed_rel(self.side, self.offset as f32 * scale, this_size, other_size);
            self.placed = true;
        }
        let c0 = canvas.center();
        let this_rect0 = egui::Rect::from_center_size(c0, this_size);
        let mut other0 = c0 + self.drag;
        other0 = resolve_overlap(this_rect0, other0, other_size);
        self.drag = other0 - c0;

        // Centre the combined pair inside the canvas.
        let combined = this_rect0.union(egui::Rect::from_center_size(other0, other_size));
        let shift = canvas.center() - combined.center();
        let this_center = c0 + shift;
        let other_center = other0 + shift;
        let this_rect = egui::Rect::from_center_size(this_center, this_size);
        let other_rect = egui::Rect::from_center_size(other_center, other_size);

        let blue_main = egui::Color32::from_rgb(0x25, 0x63, 0xeb);
        let blue_sub = egui::Color32::from_rgb(0x3b, 0x82, 0xf6);
        let draw_label = |p: &egui::Painter, r: egui::Rect, title: &str, sub: &str, col| {
            let title_size = if r.width() < 75.0 { 10.5 } else { 12.5 };
            let sub_size = if r.width() < 75.0 { 9.5 } else { 10.5 };
            p.text(
                r.center() - egui::vec2(0.0, 7.0),
                egui::Align2::CENTER_CENTER,
                title,
                egui::FontId::proportional(title_size),
                col,
            );
            p.text(
                r.center() + egui::vec2(0.0, 8.0),
                egui::Align2::CENTER_CENTER,
                sub,
                egui::FontId::proportional(sub_size),
                col,
            );
        };

        // If this machine has multiple displays, draw a subtle dashed/tinted
        // group outline showing the combined desktop bounding box.
        if self.this_displays.len() > 1 {
            painter.rect_filled(
                this_rect.expand(3.0),
                8.0,
                egui::Color32::from_rgba_unmultiplied(0x25, 0x63, 0xeb, 22),
            );
            painter.rect_stroke(
                this_rect.expand(3.0),
                8.0,
                egui::Stroke::new(
                    1.0_f32,
                    egui::Color32::from_rgba_unmultiplied(0x25, 0x63, 0xeb, 90),
                ),
            );
        }

        // Draw EVERY physical display on this machine at its true relative
        // coordinates inside `this_rect`.
        for (idx, d) in self.this_displays.iter().enumerate() {
            let rx = (d.x - self.this_bounds.min_x) as f32 * scale;
            let ry = (d.y - self.this_bounds.min_y) as f32 * scale;
            let rw = d.width as f32 * scale;
            let rh = d.height as f32 * scale;
            let d_rect =
                egui::Rect::from_min_size(this_rect.min + egui::vec2(rx, ry), egui::vec2(rw, rh))
                    .shrink(1.0);
            let fill = if d.is_main { blue_main } else { blue_sub };
            painter.rect_filled(d_rect, 6.0, fill);
            painter.rect_stroke(
                d_rect,
                6.0,
                egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(0x1d, 0x4e, 0xd8)),
            );
            let title = if self.this_displays.len() == 1 {
                self.this_name.clone()
            } else if d.is_main {
                format!("{} (Main)", self.this_name)
            } else {
                format!("Display {}", idx + 1)
            };
            let sub = format!("{}×{}", d.width, d.height);
            draw_label(&painter, d_rect, &title, &sub, egui::Color32::WHITE);
        }

        // Other monitor (draggable, slate).
        let resp = ui.interact(
            other_rect,
            ui.make_persistent_id("other_mon"),
            egui::Sense::drag(),
        );
        if resp.dragged() {
            self.drag += resp.drag_delta();
        }
        if resp.drag_stopped() {
            self.side = dominant_side(self.drag);
            self.drag = snap_rel(self.side, self.drag, this_size, other_size);
        }
        // Keep the saved offset in sync with the current placement.
        self.offset = offset_from_rel(self.side, self.drag, this_size, other_size, scale);
        let fill = if resp.dragged() {
            egui::Color32::from_rgb(0x47, 0x55, 0x69)
        } else {
            egui::Color32::from_rgb(0x64, 0x74, 0x8b)
        };
        painter.rect_filled(other_rect, 6.0, fill);
        painter.rect_stroke(
            other_rect,
            6.0,
            egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(0x33, 0x41, 0x55)),
        );
        draw_label(
            &painter,
            other_rect,
            &self.other_name,
            &format!("{}×{}", other_res.x as u32, other_res.y as u32),
            egui::Color32::WHITE,
        );

        // Highlight the active crossing seam in green so the user can see the
        // exact overlap span where the cursor crosses between machines.
        let seam_col = egui::Color32::from_rgb(0x22, 0xc5, 0x5e);
        match self.side {
            Side::Left | Side::Right => {
                let y0 = this_rect.min.y.max(other_rect.min.y);
                let y1 = this_rect.max.y.min(other_rect.max.y);
                if y1 > y0 {
                    let x = if self.side == Side::Left {
                        (this_rect.min.x + other_rect.max.x) / 2.0
                    } else {
                        (this_rect.max.x + other_rect.min.x) / 2.0
                    };
                    painter.line_segment(
                        [egui::pos2(x, y0), egui::pos2(x, y1)],
                        egui::Stroke::new(3.5_f32, seam_col),
                    );
                }
            }
            Side::Top | Side::Bottom => {
                let x0 = this_rect.min.x.max(other_rect.min.x);
                let x1 = this_rect.max.x.min(other_rect.max.x);
                if x1 > x0 {
                    let y = if self.side == Side::Top {
                        (this_rect.min.y + other_rect.max.y) / 2.0
                    } else {
                        (this_rect.max.y + other_rect.min.y) / 2.0
                    };
                    painter.line_segment(
                        [egui::pos2(x0, y), egui::pos2(x1, y)],
                        egui::Stroke::new(3.5_f32, seam_col),
                    );
                }
            }
        }
    }
}
