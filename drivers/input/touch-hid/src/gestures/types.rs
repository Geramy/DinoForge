//! Touch event constants, point/frame structs, rotation, and gesture enums.

pub const MAX_TOUCH_POINTS: usize = 10;

// InputEventAbi kinds for multi-touch (extends 1..=5 keyboard/mouse in runtime/abi)
pub const INPUT_KIND_TOUCH_DOWN: u32 = 6;
pub const INPUT_KIND_TOUCH_MOVE: u32 = 7;
pub const INPUT_KIND_TOUCH_UP: u32 = 8;
pub const INPUT_KIND_TOUCH_PINCH: u32 = 9;

/// Raw capacitive touch contact reported by a hardware touch IC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TouchPoint {
    pub tracking_id: u8,
    pub active: bool,
    pub x: u16,
    pub y: u16,
    pub pressure: u8,
}

/// Complete multi-touch scan frame (up to 10 simultaneous fingers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchFrame {
    pub points: [TouchPoint; MAX_TOUCH_POINTS],
    pub count: usize,
}

impl TouchFrame {
    pub const fn empty() -> Self {
        Self {
            points: [TouchPoint {
                tracking_id: 0,
                active: false,
                x: 0,
                y: 0,
                pressure: 0,
            }; MAX_TOUCH_POINTS],
            count: 0,
        }
    }
}

/// Per-finger tracked state inside `TouchEngine`'s 10-finger slot table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FingerSlot {
    pub tracking_id: u8,
    pub start_x: u32,
    pub start_y: u32,
    pub last_x: u32,
    pub last_y: u32,
    pub pressure: u8,
}

/// Panel orientation for phone portrait/landscape transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelRotation {
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

/// High-level multi-touch gesture classified by `TouchEngine<H>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchGesture {
    None,
    Tap { x: u32, y: u32 },
    DragMove { x: u32, y: u32 },
    SwipeUp { start_x: u32, dy: u32 },
    SwipeDown { start_x: u32, dy: u32 },
    SwipeLeft { start_y: u32, dx: u32 },
    SwipeRight { start_y: u32, dx: u32 },
    PinchZoom { center_x: u32, center_y: u32, delta_px: i32 },
}

// -----------------------------------------------------------------------------
// Shared CRTP 10-Finger Multi-Touch & Gesture Engine (zero duplication across all chips!)
// -----------------------------------------------------------------------------
