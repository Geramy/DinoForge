//! Shared Input / Touch / Keyboard / Stylus CRTP Base Core (`HidEngine<H: HidHw>`).
//!
//! Unifies multi-touch contact tracking, stylus (Wacom EMR / S Pen / Apple Pencil) sample rings,
//! keyboard event rings, coordinate normalization (`0..=65535`), and panel rotation (`0/90/180/270`)
//! across:
//! - I2C-HID (`I2cHid`), USB-HID (`UsbHid`), Apple SPI HID (`AppleSpiHid`), and Wacom EMR I2C
//!   (`WacomEmrI2c`).
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use kernel_hal::HalError;

/// Keyboard modifier bitmask constants for `HidKeyEvent::modifiers`.
pub const MOD_CTRL: u8 = 1 << 0;
pub const MOD_SHIFT: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_SUPER: u8 = 1 << 3;

const MAX_CONTACTS_CAP: usize = 10;
const STYLUS_RING_CAP: usize = 16;
const KEY_RING_CAP: usize = 32;

/// Hardware HID bus / transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidTransport {
    I2cHid,
    UsbHid,
    AppleSpiHid,
    WacomEmrI2c,
}

/// Functional HID device category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidKind {
    Touchscreen,
    Trackpad,
    Keyboard,
    Stylus,
    ComboKeyboardTrackpad,
}

/// Panel / digitizer coordinate rotation in clockwise degrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidRotation {
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

/// Static hardware descriptor supplied by an input/HID leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: HidTransport,
    pub kind: HidKind,
    pub bus_base: u64,
    pub addr_or_cs: u16,
    pub max_contacts: u8,
    pub max_x: u16,
    pub max_y: u16,
    pub supports_pressure: bool,
    pub max_pressure: u16,
    pub firmware_path: &'static str,
}

/// Multi-touch contact point reported by a touchscreen or trackpad.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TouchContact {
    pub id: u8,
    pub x: u16,
    pub y: u16,
    pub pressure: u16,
    pub active: bool,
}

/// Pen / stylus digitizer sample (Wacom EMR S Pen, USI, Apple Pencil).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StylusSample {
    pub x: u16,
    pub y: u16,
    pub pressure: u16,
    pub tilt_x: i8,
    pub tilt_y: i8,
    pub hover: bool,
    pub button_pressed: bool,
    pub tip_down: bool,
}

/// Keyboard press / release event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HidKeyEvent {
    pub scancode: u16,
    pub pressed: bool,
    pub modifiers: u8,
}

/// Normalized full-scale 16-bit surface coordinates (`0..=65535`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NormalizedPoint {
    pub x_q16: u16,
    pub y_q16: u16,
}

/// Rotates `(raw_x, raw_y)` within `[0..=max_x] x [0..=max_y]` according to `rotation`.
#[inline]
pub const fn rotate_coords(
    raw_x: u16,
    raw_y: u16,
    max_x: u16,
    max_y: u16,
    rotation: HidRotation,
) -> (u16, u16) {
    let x = if raw_x > max_x { max_x } else { raw_x };
    let y = if raw_y > max_y { max_y } else { raw_y };
    match rotation {
        HidRotation::Deg0 => (x, y),
        HidRotation::Deg90 => (max_y.saturating_sub(y), x),
        HidRotation::Deg180 => (max_x.saturating_sub(x), max_y.saturating_sub(y)),
        HidRotation::Deg270 => (y, max_x.saturating_sub(x)),
    }
}

/// Normalizes `(x, y)` against `(span_x, span_y)` into `0..=65535`.
#[inline]
pub const fn normalize_to_q16(x: u16, y: u16, span_x: u16, span_y: u16) -> NormalizedPoint {
    let x_q16 = if span_x == 0 {
        0
    } else {
        let clamped = if x > span_x { span_x } else { x };
        (((clamped as u32) * 65535 + (span_x as u32 / 2)) / (span_x as u32)) as u16
    };
    let y_q16 = if span_y == 0 {
        0
    } else {
        let clamped = if y > span_y { span_y } else { y };
        (((clamped as u32) * 65535 + (span_y as u32 / 2)) / (span_y as u32)) as u16
    };
    NormalizedPoint { x_q16, y_q16 }
}

/// Silicon-specific CRTP leaf trait for HID / touch / stylus / keyboard controllers.
pub trait HidHw: DriverMeta {
    fn hw_descriptor(&self) -> HidChipDescriptor;

    fn hw_init(&mut self) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_poll_contacts(&mut self, _out: &mut [TouchContact]) -> Result<usize, HalError> {
        Ok(0)
    }

    fn hw_poll_stylus(&mut self) -> Result<Option<StylusSample>, HalError> {
        Ok(None)
    }

    fn hw_poll_key(&mut self) -> Result<Option<HidKeyEvent>, HalError> {
        Ok(None)
    }

    fn hw_set_power(&mut self, _awake: bool) -> Result<(), HalError> {
        Ok(())
    }
}

/// Zero-cost CRTP Input / Touch / Keyboard / Stylus Engine (`HidEngine<H>`).
pub struct HidEngine<H: HidHw> {
    pub hw: H,
    initialized: bool,
    awake: bool,
    rotation: HidRotation,
    contacts: [Option<TouchContact>; MAX_CONTACTS_CAP],
    active_contacts: usize,
    stylus_ring: [StylusSample; STYLUS_RING_CAP],
    stylus_head: usize,
    stylus_len: usize,
    key_ring: [HidKeyEvent; KEY_RING_CAP],
    key_head: usize,
    key_len: usize,
    total_events: u64,
}

impl<H: HidHw> HidEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            initialized: false,
            awake: true,
            rotation: HidRotation::Deg0,
            contacts: [None; MAX_CONTACTS_CAP],
            active_contacts: 0,
            stylus_ring: [StylusSample {
                x: 0,
                y: 0,
                pressure: 0,
                tilt_x: 0,
                tilt_y: 0,
                hover: false,
                button_pressed: false,
                tip_down: false,
            }; STYLUS_RING_CAP],
            stylus_head: 0,
            stylus_len: 0,
            key_ring: [HidKeyEvent {
                scancode: 0,
                pressed: false,
                modifiers: 0,
            }; KEY_RING_CAP],
            key_head: 0,
            key_len: 0,
            total_events: 0,
        }
    }

    pub fn descriptor(&self) -> HidChipDescriptor {
        self.hw.hw_descriptor()
    }

    pub fn init(&mut self) -> Result<(), HalError> {
        self.hw.hw_init()?;
        self.initialized = true;
        Ok(())
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn is_awake(&self) -> bool {
        self.awake
    }

    pub const fn rotation(&self) -> HidRotation {
        self.rotation
    }

    pub fn set_rotation(&mut self, rotation: HidRotation) {
        self.rotation = rotation;
    }

    pub fn set_power(&mut self, awake: bool) -> Result<(), HalError> {
        self.hw.hw_set_power(awake)?;
        self.awake = awake;
        Ok(())
    }

    pub const fn contacts(&self) -> &[Option<TouchContact>; MAX_CONTACTS_CAP] {
        &self.contacts
    }

    pub const fn active_contacts(&self) -> usize {
        self.active_contacts
    }

    pub const fn stylus_pending(&self) -> usize {
        self.stylus_len
    }

    pub const fn keys_pending(&self) -> usize {
        self.key_len
    }

    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    /// Applies clamping and the engine's active `HidRotation` to raw digitizer coordinates.
    pub fn transform_coords(&self, raw_x: u16, raw_y: u16) -> (u16, u16) {
        let desc = self.hw.hw_descriptor();
        rotate_coords(raw_x, raw_y, desc.max_x, desc.max_y, self.rotation)
    }

    /// Rotates and normalizes raw digitizer coordinates into `0..=65535` full-scale space.
    pub fn normalize_coords(&self, raw_x: u16, raw_y: u16) -> NormalizedPoint {
        let desc = self.hw.hw_descriptor();
        let (rx, ry) = rotate_coords(raw_x, raw_y, desc.max_x, desc.max_y, self.rotation);
        let (span_x, span_y) = match self.rotation {
            HidRotation::Deg0 | HidRotation::Deg180 => (desc.max_x, desc.max_y),
            HidRotation::Deg90 | HidRotation::Deg270 => (desc.max_y, desc.max_x),
        };
        normalize_to_q16(rx, ry, span_x, span_y)
    }

    /// Normalizes raw contact/stylus pressure into `0..=65535`.
    pub fn normalize_pressure(&self, raw_pressure: u16) -> u16 {
        let desc = self.hw.hw_descriptor();
        if !desc.supports_pressure || desc.max_pressure == 0 {
            return 0;
        }
        let clamped = raw_pressure.min(desc.max_pressure);
        (((clamped as u32) * 65535 + (desc.max_pressure as u32 / 2)) / (desc.max_pressure as u32))
            as u16
    }

    /// Polls multi-touch contacts from hardware, applies rotation & pressure clamping, and updates
    /// the contact slot table.
    pub fn poll_contacts(&mut self) -> Result<usize, HalError> {
        if !self.awake {
            return Ok(0);
        }
        let desc = self.hw.hw_descriptor();
        let max_n = (desc.max_contacts as usize).min(MAX_CONTACTS_CAP);
        let mut raw = [TouchContact::default(); MAX_CONTACTS_CAP];
        let count = self.hw.hw_poll_contacts(&mut raw[..max_n])?.min(max_n);

        self.contacts = [None; MAX_CONTACTS_CAP];
        let mut active = 0usize;
        for contact in raw[..count].iter() {
            if !contact.active {
                continue;
            }
            let (rx, ry) = rotate_coords(contact.x, contact.y, desc.max_x, desc.max_y, self.rotation);
            let pressure = if desc.supports_pressure {
                contact.pressure.min(desc.max_pressure)
            } else {
                0
            };
            self.contacts[active] = Some(TouchContact {
                id: contact.id,
                x: rx,
                y: ry,
                pressure,
                active: true,
            });
            active += 1;
            self.total_events = self.total_events.saturating_add(1);
        }
        self.active_contacts = active;
        Ok(active)
    }

    /// Polls one stylus sample from hardware, rotates/clamps it, and appends it to the stylus ring.
    pub fn poll_stylus(&mut self) -> Result<Option<StylusSample>, HalError> {
        if !self.awake {
            return Ok(None);
        }
        let Some(mut sample) = self.hw.hw_poll_stylus()? else {
            return Ok(None);
        };
        let desc = self.hw.hw_descriptor();
        let (rx, ry) = rotate_coords(sample.x, sample.y, desc.max_x, desc.max_y, self.rotation);
        sample.x = rx;
        sample.y = ry;
        sample.pressure = if desc.supports_pressure {
            sample.pressure.min(desc.max_pressure)
        } else {
            0
        };
        if self.stylus_len == STYLUS_RING_CAP {
            self.stylus_head = (self.stylus_head + 1) % STYLUS_RING_CAP;
            self.stylus_len -= 1;
        }
        let tail = (self.stylus_head + self.stylus_len) % STYLUS_RING_CAP;
        self.stylus_ring[tail] = sample;
        self.stylus_len += 1;
        self.total_events = self.total_events.saturating_add(1);
        Ok(Some(sample))
    }

    pub fn pop_stylus(&mut self) -> Option<StylusSample> {
        if self.stylus_len == 0 {
            return None;
        }
        let sample = self.stylus_ring[self.stylus_head];
        self.stylus_head = (self.stylus_head + 1) % STYLUS_RING_CAP;
        self.stylus_len -= 1;
        Some(sample)
    }

    /// Drains up to `KEY_RING_CAP` pending key events from hardware into the key ring buffer.
    pub fn poll_keys(&mut self) -> Result<usize, HalError> {
        if !self.awake {
            return Ok(0);
        }
        let mut polled = 0usize;
        for _ in 0..KEY_RING_CAP {
            let Some(ev) = self.hw.hw_poll_key()? else {
                break;
            };
            if self.key_len == KEY_RING_CAP {
                self.key_head = (self.key_head + 1) % KEY_RING_CAP;
                self.key_len -= 1;
            }
            let tail = (self.key_head + self.key_len) % KEY_RING_CAP;
            self.key_ring[tail] = ev;
            self.key_len += 1;
            self.total_events = self.total_events.saturating_add(1);
            polled += 1;
        }
        Ok(polled)
    }

    pub fn pop_key(&mut self) -> Option<HidKeyEvent> {
        if self.key_len == 0 {
            return None;
        }
        let ev = self.key_ring[self.key_head];
        self.key_head = (self.key_head + 1) % KEY_RING_CAP;
        self.key_len -= 1;
        Some(ev)
    }
}
