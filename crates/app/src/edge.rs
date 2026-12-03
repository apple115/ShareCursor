//! Screen-edge detection for automatic control hand-off.
//!
//! When the server cursor reaches an edge that has a neighbour in the monitor
//! manager layout, control is handed to that neighbour — the seamless
//! "just push the mouse to the other screen" behaviour, no hotkey needed.

use sharecursor_protocol::Edge;

/// Physical monitor rectangle in the OS virtual-desktop coordinate space.
///
/// On multi-monitor setups (e.g. a MacBook built-in display next to an external
/// display), secondary monitors can have negative `x`/`y` coordinates or extend
/// beyond the main display's dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_main: bool,
}

/// Union bounding box covering all physical displays on one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopBounds {
    pub min_x: i32,
    pub min_y: i32,
    pub width: u32,
    pub height: u32,
}

impl DesktopBounds {
    /// Compute the bounding box covering all `displays`. Falls back to a
    /// 1920×1080 origin-aligned box if `displays` is empty.
    #[allow(dead_code)]
    pub fn from_displays(displays: &[DisplayRect]) -> Self {
        if displays.is_empty() {
            return Self {
                min_x: 0,
                min_y: 0,
                width: 1920,
                height: 1080,
            };
        }
        let mut min_x = i32::MAX;
        let mut min_y = i32::MAX;
        let mut max_x = i32::MIN;
        let mut max_y = i32::MIN;
        for d in displays {
            min_x = min_x.min(d.x);
            min_y = min_y.min(d.y);
            max_x = max_x.max(d.x + d.width as i32);
            max_y = max_y.max(d.y + d.height as i32);
        }
        Self {
            min_x,
            min_y,
            width: (max_x - min_x).max(1) as u32,
            height: (max_y - min_y).max(1) as u32,
        }
    }

    #[allow(dead_code)]
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }
}

/// Which edges of this machine's screen (or multi-monitor desktop) border
/// another machine, plus the desktop origin and dimensions used to test the
/// cursor position.
#[derive(Debug, Clone, Copy)]
pub struct EdgeConfig {
    pub min_x: i32,
    pub min_y: i32,
    pub width: i32,
    pub height: i32,
    pub left: bool,
    pub right: bool,
    pub top: bool,
    pub bottom: bool,
}

impl EdgeConfig {
    /// Build from a single-display screen size rooted at `(0, 0)` and which
    /// edges have neighbours.
    #[allow(dead_code)]
    pub fn new(width: u32, height: u32, left: bool, right: bool, top: bool, bottom: bool) -> Self {
        Self::with_origin(0, 0, width, height, left, right, top, bottom)
    }

    /// Build from virtual-desktop bounds `(min_x, min_y, width, height)` so
    /// multi-monitor setups only trigger on true outer edges, never on internal
    /// seams between local displays.
    #[allow(clippy::too_many_arguments)]
    pub fn with_origin(
        min_x: i32,
        min_y: i32,
        width: u32,
        height: u32,
        left: bool,
        right: bool,
        top: bool,
        bottom: bool,
    ) -> Self {
        Self {
            min_x,
            min_y,
            width: width as i32,
            height: height as i32,
            left,
            right,
            top,
            bottom,
        }
    }

    /// No neighbours anywhere (auto edge-switching effectively disabled).
    pub fn none() -> Self {
        Self {
            min_x: 0,
            min_y: 0,
            width: 0,
            height: 0,
            left: false,
            right: false,
            top: false,
            bottom: false,
        }
    }

    /// If the cursor at `(x, y)` sits on an outer edge that has a neighbour,
    /// return that edge. Left/right take priority over top/bottom at corners.
    pub fn hit(&self, x: i32, y: i32) -> Option<Edge> {
        if self.left && self.width > 0 && x <= self.min_x {
            return Some(Edge::Left);
        }
        if self.right && self.width > 0 && x >= self.min_x + self.width - 1 {
            return Some(Edge::Right);
        }
        if self.top && self.height > 0 && y <= self.min_y {
            return Some(Edge::Top);
        }
        if self.bottom && self.height > 0 && y >= self.min_y + self.height - 1 {
            return Some(Edge::Bottom);
        }
        None
    }

    /// Convert a raw OS cursor coordinate `(x, y)` to a 0-based perpendicular
    /// offset along `edge` within this desktop's bounds.
    #[allow(dead_code)]
    pub fn perp_for(&self, edge: Edge, x: i32, y: i32) -> i32 {
        match edge {
            Edge::Left | Edge::Right => y - self.min_y,
            Edge::Top | Edge::Bottom => x - self.min_x,
        }
    }
}

/// Absolute pixel where the cursor should appear when control enters a desktop
/// with bounds `bounds` from `edge`, at 0-based perpendicular pixel `perp`.
#[allow(dead_code)]
pub fn entry_point_in(bounds: DesktopBounds, edge: Edge, perp: i32) -> (i32, i32) {
    let (rx, ry) = entry_point(edge, perp, bounds.width, bounds.height);
    (bounds.min_x + rx, bounds.min_y + ry)
}

/// Absolute pixel where the cursor should appear when control enters a screen
/// of size `w`×`h` from `edge`, at perpendicular pixel `perp` along that edge
/// (vertical for left/right, horizontal for top/bottom).
pub fn entry_point(edge: Edge, perp: i32, w: u32, h: u32) -> (i32, i32) {
    let (wi, hi) = (w as i32, h as i32);
    let max_x = (wi - 1).max(0);
    let max_y = (hi - 1).max(0);
    let py = perp.clamp(0, max_y);
    let px = perp.clamp(0, max_x);
    const INSET: i32 = 8;
    match edge {
        Edge::Left => (INSET.min(max_x), py),
        Edge::Right => ((max_x - INSET).max(0), py),
        Edge::Top => (px, INSET.min(max_y)),
        Edge::Bottom => (px, (max_y - INSET).max(0)),
    }
}

/// The perpendicular axis length of `edge` on a `w`×`h` screen: height for a
/// left/right edge, width for a top/bottom edge.
pub fn perp_dim(edge: Edge, w: u32, h: u32) -> u32 {
    match edge {
        Edge::Left | Edge::Right => h,
        Edge::Top | Edge::Bottom => w,
    }
}

/// Map a perpendicular position on the SERVER's exit edge to the CLIENT's local
/// entry position, given `offset` (the client screen's top/left relative to the
/// server's, in server pixels). Clamped to the client's dimension.
pub fn map_to_client(server_perp: i32, offset: i32, client_dim: u32) -> i32 {
    (server_perp - offset).clamp(0, (client_dim as i32 - 1).max(0))
}

/// Inverse of [`map_to_client`] (kept for tests/documentation of the mapping).
#[allow(dead_code)]
pub fn map_to_server(client_perp: i32, offset: i32, server_dim: u32) -> i32 {
    (client_perp + offset).clamp(0, (server_dim as i32 - 1).max(0))
}

/// The span along THIS screen's border edge (`0..this_dim`) that actually
/// overlaps the neighbour — i.e. where a crossing is allowed, like two real
/// adjacent monitors. Outside this span the edge is a wall. `offset` is the
/// neighbour's start along the edge relative to ours; `other_dim` its size
/// along the edge (`<=0` means "unknown", so the whole edge stays active).
pub fn overlap_span(this_dim: i32, offset: i32, other_dim: i32) -> (i32, i32) {
    if other_dim <= 0 {
        return (0, this_dim);
    }
    (offset.max(0), (offset + other_dim).min(this_dim))
}

/// The overlap span expressed in the CLIENT's coordinates, computed by the
/// server so it can tell the client where it is allowed to cross back. In the
/// client's frame our screen sits at `[-offset, -offset + this_dim]`.
pub fn client_return_span(offset: i32, this_dim: i32, client_dim: i32) -> (i32, i32) {
    if this_dim <= 0 {
        return (0, client_dim);
    }
    ((-offset).max(0), (-offset + this_dim).min(client_dim))
}

/// Is `along` (a position along the edge) inside the inclusive span?
pub fn in_span(along: i32, span: (i32, i32)) -> bool {
    along >= span.0 && along <= span.1
}

/// Reject edge transitions when the screens do not actually overlap in the
/// current arrangement. This is a safety check for the mouse-freeze bug: a
/// configured edge is only a hand-off candidate if the overlap span is valid and
/// the cursor sits within it. Without this guard, stale or partially configured
/// layout data can leave the app stuck in the "my pointer is away" state.
pub fn crossing_allowed(
    local_screen: (u32, u32),
    peer_screen: (u32, u32),
    edge: Edge,
    perp: i32,
    offset: i32,
) -> bool {
    let (this_dim, other_dim) = match edge {
        Edge::Left | Edge::Right => (local_screen.1 as i32, peer_screen.1 as i32),
        Edge::Top | Edge::Bottom => (local_screen.0 as i32, peer_screen.0 as i32),
    };
    if this_dim <= 0 || other_dim <= 0 {
        return false;
    }
    let span = overlap_span(this_dim, offset, other_dim);
    span.1 > span.0 && in_span(perp, span)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_point_lands_on_the_right_edge() {
        // Enter the LEFT edge 400px down an 800px-tall screen.
        assert_eq!(entry_point(Edge::Left, 400, 1000, 800), (8, 400));
        // Enter the BOTTOM edge 250px across a 1000px-wide screen.
        assert_eq!(entry_point(Edge::Bottom, 250, 1000, 800), (250, 791));
        // Out-of-range perp is clamped onto the screen.
        assert_eq!(entry_point(Edge::Left, 5000, 1000, 800), (8, 799));
    }

    #[test]
    fn overlap_only_where_monitors_meet() {
        // Server (top) 2560 wide; client (Mac) 1470 wide, sitting 545px in.
        // Only the middle band of the server's edge overlaps the client.
        assert_eq!(overlap_span(2560, 545, 1470), (545, 2015));
        // A narrow screen fully under a wide neighbour => the whole edge is live.
        assert_eq!(overlap_span(1470, -545, 2560), (0, 1470));
        // Unknown neighbour size => whole edge stays active (safe default).
        assert_eq!(overlap_span(1470, 0, 0), (0, 1470));
        assert!(in_span(1000, (545, 2015)));
        assert!(!in_span(100, (545, 2015))); // far left = wall
    }

    #[test]
    fn client_return_span_is_the_mirror() {
        // Server (Mac, 1470) sits 545px into the wide client (Windows, 2560):
        // from Mac, Windows starts 545px to the LEFT => offset = -545.
        assert_eq!(client_return_span(-545, 1470, 2560), (545, 2015));
    }

    #[test]
    fn offset_mapping_is_reciprocal() {
        // Client shifted DOWN by 200px relative to the server.
        // Server leaves at y=500 => client enters at 500-200 = 300.
        assert_eq!(map_to_client(500, 200, 1440), 300);
        // Client leaves at y=300 => server enters at 300+200 = 500.
        assert_eq!(map_to_server(300, 200, 956), 500);
        // Beyond the client screen is clamped.
        assert_eq!(map_to_client(100, 200, 1440), 0); // 100-200 = -100 -> 0
    }

    #[test]
    fn detects_right_edge_only_when_neighbour_present() {
        let cfg = EdgeConfig::new(1920, 1080, false, true, false, false);
        assert_eq!(cfg.hit(1919, 500), Some(Edge::Right));
        assert_eq!(cfg.hit(1920, 500), Some(Edge::Right));
        assert_eq!(cfg.hit(0, 500), None); // left has no neighbour
        assert_eq!(cfg.hit(960, 500), None); // middle
    }

    #[test]
    fn detects_all_configured_edges() {
        let cfg = EdgeConfig::new(1000, 800, true, true, true, true);
        assert_eq!(cfg.hit(0, 400), Some(Edge::Left));
        assert_eq!(cfg.hit(999, 400), Some(Edge::Right));
        assert_eq!(cfg.hit(500, 0), Some(Edge::Top));
        assert_eq!(cfg.hit(500, 799), Some(Edge::Bottom));
    }

    #[test]
    fn none_config_never_hits() {
        let cfg = EdgeConfig::none();
        assert_eq!(cfg.hit(0, 0), None);
        assert_eq!(cfg.hit(-5, -5), None);
    }

    #[test]
    fn invalid_layout_never_counts_as_crossing() {
        // Unknown/zero peer screen size (stale layout) must not open the edge.
        assert!(!crossing_allowed((1920, 1080), (0, 0), Edge::Right, 900, 0));
        // Zero local screen size must not open the edge either.
        assert!(!crossing_allowed((0, 0), (1920, 1080), Edge::Right, 0, 0));
        // Screens that merely touch at a corner (degenerate span) are a wall:
        // the span below collapses to (0, 0), which the naive in_span check
        // would still let through at perp == 0.
        assert!(!crossing_allowed(
            (1920, 1080),
            (1920, 1080),
            Edge::Right,
            0,
            -1080
        ));
        // Outside the overlap span is a wall.
        assert!(!crossing_allowed(
            (1920, 1080),
            (1920, 1080),
            Edge::Right,
            2000,
            0
        ));
        // A genuine overlap still allows the hand-off.
        assert!(crossing_allowed(
            (1920, 1080),
            (1920, 1080),
            Edge::Right,
            500,
            0
        ));
    }

    #[test]
    fn multimonitor_outer_edges_ignore_internal_seams() {
        // Built-in MacBook display to the left of main 2560x1440 monitor.
        let displays = [
            DisplayRect {
                x: 0,
                y: 0,
                width: 2560,
                height: 1440,
                is_main: true,
            },
            DisplayRect {
                x: -1512,
                y: 458,
                width: 1512,
                height: 982,
                is_main: false,
            },
        ];
        let bounds = DesktopBounds::from_displays(&displays);
        assert_eq!(bounds.min_x, -1512);
        assert_eq!(bounds.min_y, 0);
        assert_eq!(bounds.width, 4072);
        assert_eq!(bounds.height, 1440);

        let cfg = EdgeConfig::with_origin(
            bounds.min_x,
            bounds.min_y,
            bounds.width,
            bounds.height,
            true,
            true,
            false,
            false,
        );
        // Crossing the internal seam between the two Mac displays must NOT trigger.
        assert_eq!(cfg.hit(0, 600), None);
        // True outer left edge of the MacBook display triggers Left.
        assert_eq!(cfg.hit(-1512, 600), Some(Edge::Left));
        // True outer right edge of the external monitor triggers Right.
        assert_eq!(cfg.hit(2559, 600), Some(Edge::Right));
        // Entry point lands inside the MacBook display's left edge.
        assert_eq!(entry_point_in(bounds, Edge::Left, 600), (-1504, 600));
    }

    #[test]
    fn zero_dimensions_never_panic_on_clamp() {
        assert_eq!(entry_point(Edge::Left, 500, 0, 0), (0, 0));
        assert_eq!(entry_point(Edge::Right, 500, 0, 0), (0, 0));
        assert_eq!(map_to_client(500, 100, 0), 0);
        assert_eq!(map_to_server(500, 100, 0), 0);
    }
}
