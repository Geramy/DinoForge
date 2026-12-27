//! Multi-touch contact data types, 10-finger slot tracker, panel rotation, and
//! high-level gesture recognition engine (`TouchEngine<H>`).

use kernel_hal::HalError;
use runtime_abi::syscall::InputEventAbi;

use crate::i2c::{FocalTechFt5xHw, GoodixGt9xxHw, I2cHidTouchHw, TouchControllerHw};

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
pub struct TouchEngine<H: TouchControllerHw> {
    pub hw: H,
    pub screen_w: u32,
    pub screen_h: u32,
    pub rotation: PanelRotation,
    slots: [Option<FingerSlot>; MAX_TOUCH_POINTS],
    active_count: usize,
    last_pinch_dist: Option<u32>,
}

impl<H: TouchControllerHw> TouchEngine<H> {
    pub const fn new(hw: H, screen_w: u32, screen_h: u32, rotation: PanelRotation) -> Self {
        Self {
            hw,
            screen_w,
            screen_h,
            rotation,
            slots: [None; MAX_TOUCH_POINTS],
            active_count: 0,
            last_pinch_dist: None,
        }
    }

    pub const fn controller_name(&self) -> &'static str {
        H::NAME
    }

    pub fn active_fingers(&self) -> usize {
        self.active_count
    }

    pub fn slots(&self) -> &[Option<FingerSlot>; MAX_TOUCH_POINTS] {
        &self.slots
    }

    pub fn finger_slot(&self, tracking_id: u8) -> Option<FingerSlot> {
        self.slots
            .iter()
            .flatten()
            .find(|s| s.tracking_id == tracking_id)
            .copied()
    }

    /// Maps raw panel coordinates `(rx, ry)` into screen pixels `(0..screen_w, 0..screen_h)` with
    /// aspect-ratio-preserving rotation (`Deg90` and `Deg270` scale raw `ry` across `screen_w`
    /// and raw `rx` across `screen_h` before inverting the rotated axis).
    pub fn map_coords(&self, rx: u16, ry: u16) -> (u32, u32) {
        let max_x = (H::MAX_X as u64).max(1);
        let max_y = (H::MAX_Y as u64).max(1);
        let cx = (rx as u64).min(max_x);
        let cy = (ry as u64).min(max_y);
        let w_max = self.screen_w.saturating_sub(1) as u64;
        let h_max = self.screen_h.saturating_sub(1) as u64;

        match self.rotation {
            PanelRotation::Deg0 => {
                let x = ((cx * w_max) / max_x) as u32;
                let y = ((cy * h_max) / max_y) as u32;
                (x, y)
            }
            PanelRotation::Deg90 => {
                // 90 deg CW: sensor Y spans screen X (inverted), sensor X spans screen Y
                let x = (w_max - ((cy * w_max) / max_y)) as u32;
                let y = ((cx * h_max) / max_x) as u32;
                (x, y)
            }
            PanelRotation::Deg180 => {
                let x = (w_max - ((cx * w_max) / max_x)) as u32;
                let y = (h_max - ((cy * h_max) / max_y)) as u32;
                (x, y)
            }
            PanelRotation::Deg270 => {
                // 270 deg CW: sensor Y spans screen X, sensor X spans screen Y (inverted)
                let x = ((cy * w_max) / max_y) as u32;
                let y = (h_max - ((cx * h_max) / max_x)) as u32;
                (x, y)
            }
        }
    }

    /// Processes a multi-touch frame, maintaining up to 10 independent `FingerSlot`s keyed by
    /// `tracking_id` and returning `(Option<InputEventAbi>, TouchGesture)`.
    pub fn process_frame(&mut self, frame: &TouchFrame) -> (Option<InputEventAbi>, TouchGesture) {
        let prev_active_count = self.active_count;
        let n_in = frame.count.min(MAX_TOUCH_POINTS);

        // 1. Mark which currently tracked slots remain present in this frame
        let mut seen = [false; MAX_TOUCH_POINTS];
        let mut primary_down: Option<(u8, u32, u32)> = None;
        let mut primary_move: Option<(u8, u32, u32)> = None;

        for pt in &frame.points[..n_in] {
            if !pt.active {
                continue;
            }
            let (x, y) = self.map_coords(pt.x, pt.y);
            if let Some(slot_idx) = self
                .slots
                .iter()
                .position(|s| matches!(s, Some(f) if f.tracking_id == pt.tracking_id))
            {
                seen[slot_idx] = true;
                if let Some(f) = &mut self.slots[slot_idx] {
                    f.last_x = x;
                    f.last_y = y;
                    f.pressure = pt.pressure;
                }
                if primary_move.is_none() {
                    primary_move = Some((pt.tracking_id, x, y));
                }
            } else if let Some(free_idx) = self.slots.iter().position(|s| s.is_none()) {
                seen[free_idx] = true;
                self.slots[free_idx] = Some(FingerSlot {
                    tracking_id: pt.tracking_id,
                    start_x: x,
                    start_y: y,
                    last_x: x,
                    last_y: y,
                    pressure: pt.pressure,
                });
                if primary_down.is_none() {
                    primary_down = Some((pt.tracking_id, x, y));
                }
            }
        }

        // 2. Release any slots that lifted in this frame
        let mut lifted: Option<FingerSlot> = None;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_some() && !seen[i] {
                if lifted.is_none() {
                    lifted = *slot;
                }
                *slot = None;
            }
        }

        // Recompute active finger count
        self.active_count = self.slots.iter().filter(|s| s.is_some()).count();

        // 3. Multi-touch (>= 2 fingers): 2-finger Pinch-to-Zoom using first two active slots
        if self.active_count >= 2 {
            let mut active_pair = [None; 2];
            let mut found = 0usize;
            for f in self.slots.iter().flatten() {
                active_pair[found] = Some(*f);
                found += 1;
                if found == 2 {
                    break;
                }
            }
            let f0 = active_pair[0].unwrap();
            let f1 = active_pair[1].unwrap();
            let dx = f0.last_x.abs_diff(f1.last_x);
            let dy = f0.last_y.abs_diff(f1.last_y);
            let dist = isqrt_u64((dx as u64) * (dx as u64) + (dy as u64) * (dy as u64)) as u32;
            let cx = (f0.last_x + f1.last_x) / 2;
            let cy = (f0.last_y + f1.last_y) / 2;
            let prev = self.last_pinch_dist.replace(dist);
            if let Some(p) = prev {
                let delta = (dist as i32) - (p as i32);
                if delta.abs() >= 4 {
                    return (
                        Some(InputEventAbi {
                            kind: INPUT_KIND_TOUCH_PINCH,
                            a: cx,
                            b: delta as u32,
                            _pad: cy,
                        }),
                        TouchGesture::PinchZoom {
                            center_x: cx,
                            center_y: cy,
                            delta_px: delta,
                        },
                    );
                }
            }
            if let Some((id, x, y)) = primary_down {
                return (
                    Some(InputEventAbi {
                        kind: INPUT_KIND_TOUCH_DOWN,
                        a: x,
                        b: y,
                        _pad: id as u32,
                    }),
                    TouchGesture::None,
                );
            }
            return (None, TouchGesture::None);
        }

        self.last_pinch_dist = None;

        // 4. Single active finger -> Down or DragMove
        if self.active_count == 1 {
            if let Some((id, x, y)) = primary_down {
                return (
                    Some(InputEventAbi {
                        kind: INPUT_KIND_TOUCH_DOWN,
                        a: x,
                        b: y,
                        _pad: id as u32,
                    }),
                    TouchGesture::None,
                );
            }
            if let Some((id, x, y)) = primary_move {
                return (
                    Some(InputEventAbi {
                        kind: INPUT_KIND_TOUCH_MOVE,
                        a: x,
                        b: y,
                        _pad: id as u32,
                    }),
                    TouchGesture::DragMove { x, y },
                );
            }
        }

        // 5. All fingers lifted -> classify Tap vs directional Swipe from the lifted slot!
        if self.active_count == 0
            && prev_active_count == 1
            && let Some(slot) = lifted
        {
            let dx = (slot.last_x as i32) - (slot.start_x as i32);
            let dy = (slot.last_y as i32) - (slot.start_y as i32);
            let adx = dx.unsigned_abs();
            let ady = dy.unsigned_abs();
            let gesture = if adx < 18 && ady < 18 {
                TouchGesture::Tap {
                    x: slot.last_x,
                    y: slot.last_y,
                }
            } else if ady >= adx {
                if dy < 0 {
                    TouchGesture::SwipeUp {
                        start_x: slot.start_x,
                        dy: ady,
                    }
                } else {
                    TouchGesture::SwipeDown {
                        start_x: slot.start_x,
                        dy: ady,
                    }
                }
            } else if dx < 0 {
                TouchGesture::SwipeLeft {
                    start_y: slot.start_y,
                    dx: adx,
                }
            } else {
                TouchGesture::SwipeRight {
                    start_y: slot.start_y,
                    dx: adx,
                }
            };
            return (
                Some(InputEventAbi {
                    kind: INPUT_KIND_TOUCH_UP,
                    a: slot.last_x,
                    b: slot.last_y,
                    _pad: slot.tracking_id as u32,
                }),
                gesture,
            );
        }

        if let Some(slot) = lifted {
            return (
                Some(InputEventAbi {
                    kind: INPUT_KIND_TOUCH_UP,
                    a: slot.last_x,
                    b: slot.last_y,
                    _pad: slot.tracking_id as u32,
                }),
                TouchGesture::None,
            );
        }

        (None, TouchGesture::None)
    }

    /// Polls the hardware IC over MMIO I2C and feeds any new frame into the gesture recognizer.
    pub fn poll(&mut self) -> Result<(Option<InputEventAbi>, TouchGesture), HalError> {
        match self.hw.poll_raw_frame()? {
            Some(f) => Ok(self.process_frame(&f)),
            None => Ok((None, TouchGesture::None)),
        }
    }
}

pub const fn new_goodix_engine(
    i2c_mmio_virt: Option<u64>,
    screen_w: u32,
    screen_h: u32,
) -> TouchEngine<GoodixGt9xxHw> {
    TouchEngine::new(
        GoodixGt9xxHw::new(i2c_mmio_virt),
        screen_w,
        screen_h,
        PanelRotation::Deg0,
    )
}

pub const fn new_focaltech_engine(
    i2c_mmio_virt: Option<u64>,
    screen_w: u32,
    screen_h: u32,
) -> TouchEngine<FocalTechFt5xHw> {
    TouchEngine::new(
        FocalTechFt5xHw::new(i2c_mmio_virt),
        screen_w,
        screen_h,
        PanelRotation::Deg0,
    )
}

pub const fn new_i2c_hid_engine(
    i2c_mmio_virt: Option<u64>,
    screen_w: u32,
    screen_h: u32,
) -> TouchEngine<I2cHidTouchHw> {
    TouchEngine::new(
        I2cHidTouchHw::new(i2c_mmio_virt),
        screen_w,
        screen_h,
        PanelRotation::Deg0,
    )
}

fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}
