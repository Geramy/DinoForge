//! Samsung Galaxy S25 Ultra (`SM-S938W`) Wacom EMR S-Pen Digitizer CRTP Leaf
//! (`WacomSpenHw`, `HidEngine<WacomSpenHw>`).
//!
//! Operates over `MmioI2cBus` (Qualcomm SM8750 QUPv3 GENI I2C @ `0x00A9_0000`, 7-bit I2C
//! address `0x56`):
//! - 4096-level tip pressure (`0..=4095`).
//! - Dual-axis pen tilt (`tilt_x`, `tilt_y` in degrees `-60..=60`).
//! - Air hover detection (`hover: true, tip_down: false`) and side barrel button state.
//! - Chassis Hall-effect dock/insertion state (`SpenDockState::Docked` / `Undocked`).
//! - Exact `1440 x 3120` S25 Ultra WQHD+ display coordinate mapping from 0.01 mm EMR digitizer
//!   units (`14400 x 31200`).
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use crate::i2c::{I2cControllerKind, MmioI2cBus};
use kernel_driver_kit::hid_crtp::{
    HidChipDescriptor, HidHw, HidKind, HidTransport, StylusSample,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Wacom EMR S-Pen 7-bit I2C slave address on Samsung Galaxy S25 Ultra (`SM-S938W`).
pub const WACOM_SPEN_I2C_ADDR: u8 = 0x56;
/// Qualcomm SM8750 QUPv3 GENI I2C host controller base address for S-Pen digitizer.
pub const SM8750_WACOM_QUP_I2C_BASE: u64 = 0x00A9_0000;

/// Wacom EMR I2C register addresses.
pub const WACOM_SPEN_REG_QUERY: u8 = 0x04;
pub const WACOM_SPEN_REG_DATA: u8 = 0x05;
pub const WACOM_SPEN_REG_POWER: u8 = 0x08;
pub const WACOM_SPEN_REG_HALL: u8 = 0x0A;

/// Samsung Galaxy S25 Ultra WQHD+ display resolution (`1440 x 3120`) & 0.01 mm EMR sensor span.
pub const WACOM_SPEN_MAX_X: u16 = 1440;
pub const WACOM_SPEN_MAX_Y: u16 = 3120;
pub const WACOM_SPEN_RAW_MAX_X: u16 = 14_400;
pub const WACOM_SPEN_RAW_MAX_Y: u16 = 31_200;
pub const WACOM_SPEN_MAX_PRESSURE: u16 = 4095;

/// Fixed length of a Wacom EMR S-Pen I2C input report packet.
pub const WACOM_SPEN_REPORT_LEN: usize = 12;
pub const WACOM_SPEN_REPORT_ID_EMR: u8 = 0x02;

/// Report flag bits (byte 2 of the 12-byte Wacom EMR report).
pub const WACOM_FLAG_TIP: u8 = 1 << 0;
pub const WACOM_FLAG_SIDE_BUTTON: u8 = 1 << 1;
pub const WACOM_FLAG_ERASER: u8 = 1 << 2;
pub const WACOM_FLAG_IN_RANGE: u8 = 1 << 5;

const SPEN_QUEUE_CAP: usize = 16;

/// S-Pen silo Hall-effect sensor state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpenDockState {
    Docked,
    Undocked,
}

/// Static `HidChipDescriptor` for the Samsung Galaxy S25 Ultra (`SM-S938W`) Wacom EMR S-Pen.
pub const WACOM_SPEN_S25U_DESCRIPTOR: HidChipDescriptor = HidChipDescriptor {
    name: "wacom-spen-s25u",
    vendor: "Wacom",
    transport: HidTransport::WacomEmrI2c,
    kind: HidKind::Stylus,
    bus_base: SM8750_WACOM_QUP_I2C_BASE,
    addr_or_cs: WACOM_SPEN_I2C_ADDR as u16,
    max_contacts: 1,
    max_x: WACOM_SPEN_MAX_X,
    max_y: WACOM_SPEN_MAX_Y,
    supports_pressure: true,
    max_pressure: WACOM_SPEN_MAX_PRESSURE,
    firmware_path: "firmware/input/wacom/s25u_emr_fw.bin",
};

/// Maps raw 0.01 mm Wacom EMR digitizer coordinates (`0..=14400`, `0..=31200`) into
/// Samsung Galaxy S25 Ultra `1440 x 3120` display pixels.
#[inline]
pub const fn map_emr_to_display(raw_x: u16, raw_y: u16) -> (u16, u16) {
    let cx = if raw_x > WACOM_SPEN_RAW_MAX_X {
        WACOM_SPEN_RAW_MAX_X
    } else {
        raw_x
    };
    let cy = if raw_y > WACOM_SPEN_RAW_MAX_Y {
        WACOM_SPEN_RAW_MAX_Y
    } else {
        raw_y
    };
    let px = ((cx as u32) * (WACOM_SPEN_MAX_X as u32)) / (WACOM_SPEN_RAW_MAX_X as u32);
    let py = ((cy as u32) * (WACOM_SPEN_MAX_Y as u32)) / (WACOM_SPEN_RAW_MAX_Y as u32);
    (px as u16, py as u16)
}

/// Encodes a 12-byte Wacom EMR S-Pen I2C report packet:
/// `[len=12, report_id=0x02, flags, raw_x_lo, raw_x_hi, raw_y_lo, raw_y_hi, p_lo, p_hi, tilt_x, tilt_y, hall]`.
#[allow(clippy::too_many_arguments)]
pub const fn encode_wacom_emr_report(
    flags: u8,
    raw_x: u16,
    raw_y: u16,
    pressure: u16,
    tilt_x: i8,
    tilt_y: i8,
    docked: bool,
) -> [u8; WACOM_SPEN_REPORT_LEN] {
    let xb = raw_x.to_le_bytes();
    let yb = raw_y.to_le_bytes();
    let pb = pressure.to_le_bytes();
    [
        WACOM_SPEN_REPORT_LEN as u8,
        WACOM_SPEN_REPORT_ID_EMR,
        flags,
        xb[0],
        xb[1],
        yb[0],
        yb[1],
        pb[0],
        pb[1],
        tilt_x as u8,
        tilt_y as u8,
        if docked { 1 } else { 0 },
    ]
}

/// Decodes a 12-byte Wacom EMR S-Pen I2C report into `(SpenDockState, Option<StylusSample>)`.
/// Returns `Ok((SpenDockState::Docked, None))` when the Hall sensor indicates the S-Pen is docked.
pub fn decode_wacom_emr_report(
    raw: &[u8],
) -> Result<(SpenDockState, Option<StylusSample>), HalError> {
    if raw.len() < WACOM_SPEN_REPORT_LEN {
        return Err(HalError::InvalidAlignment);
    }
    if raw[1] != WACOM_SPEN_REPORT_ID_EMR {
        return Err(HalError::Unsupported);
    }
    let dock = if (raw[11] & 1) != 0 {
        SpenDockState::Docked
    } else {
        SpenDockState::Undocked
    };
    if dock == SpenDockState::Docked {
        return Ok((dock, None));
    }

    let flags = raw[2];
    let tip_down = (flags & WACOM_FLAG_TIP) != 0;
    let button_pressed = (flags & WACOM_FLAG_SIDE_BUTTON) != 0;
    let in_range = (flags & WACOM_FLAG_IN_RANGE) != 0;

    if !tip_down && !in_range {
        return Ok((dock, None));
    }

    let raw_x = u16::from_le_bytes([raw[3], raw[4]]);
    let raw_y = u16::from_le_bytes([raw[5], raw[6]]);
    let (x, y) = map_emr_to_display(raw_x, raw_y);
    let raw_pressure = u16::from_le_bytes([raw[7], raw[8]]).min(WACOM_SPEN_MAX_PRESSURE);
    let pressure = if tip_down { raw_pressure } else { 0 };
    let tilt_x = (raw[9] as i8).clamp(-60, 60);
    let tilt_y = (raw[10] as i8).clamp(-60, 60);

    Ok((
        dock,
        Some(StylusSample {
            x,
            y,
            pressure,
            tilt_x,
            tilt_y,
            hover: in_range && !tip_down,
            button_pressed,
            tip_down,
        }),
    ))
}

/// Samsung Galaxy S25 Ultra (`SM-S938W`) Wacom EMR S-Pen Digitizer Leaf (`HidEngine<WacomSpenHw>`).
pub struct WacomSpenHw {
    i2c: MmioI2cBus,
    dock_state: SpenDockState,
    awake: bool,
    initialized: bool,
    injected_reports: [[u8; WACOM_SPEN_REPORT_LEN]; SPEN_QUEUE_CAP],
    inj_head: usize,
    inj_len: usize,
    samples_decoded: u64,
}

impl DriverMeta for WacomSpenHw {
    const NAME: &'static str = "wacom-spen-s25u";
    const KIND: DriverKind = DriverKind::Input;
}

impl WacomSpenHw {
    /// Creates a Wacom EMR S-Pen digitizer driver on Qualcomm SM8750 QUPv3 GENI I2C (`0x56`).
    pub const fn new(i2c_mmio_virt: Option<u64>) -> Self {
        Self::with_controller(i2c_mmio_virt, I2cControllerKind::QualcommGeniQup)
    }

    pub const fn with_controller(i2c_mmio_virt: Option<u64>, kind: I2cControllerKind) -> Self {
        Self {
            i2c: MmioI2cBus::with_kind(i2c_mmio_virt, kind),
            dock_state: SpenDockState::Undocked,
            awake: true,
            initialized: false,
            injected_reports: [[0u8; WACOM_SPEN_REPORT_LEN]; SPEN_QUEUE_CAP],
            inj_head: 0,
            inj_len: 0,
            samples_decoded: 0,
        }
    }

    pub const fn i2c_bus(&self) -> &MmioI2cBus {
        &self.i2c
    }

    pub const fn dock_state(&self) -> SpenDockState {
        self.dock_state
    }

    pub const fn is_docked(&self) -> bool {
        matches!(self.dock_state, SpenDockState::Docked)
    }

    pub fn set_dock_state(&mut self, state: SpenDockState) {
        self.dock_state = state;
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn is_awake(&self) -> bool {
        self.awake
    }

    pub const fn samples_decoded(&self) -> u64 {
        self.samples_decoded
    }

    /// Enqueues a raw 12-byte Wacom EMR report for detached host testing or interrupt-ring replay.
    pub fn feed_raw_report(&mut self, raw: [u8; WACOM_SPEN_REPORT_LEN]) -> Result<(), HalError> {
        if self.inj_len >= SPEN_QUEUE_CAP {
            return Err(HalError::Exhausted);
        }
        let tail = (self.inj_head + self.inj_len) % SPEN_QUEUE_CAP;
        self.injected_reports[tail] = raw;
        self.inj_len += 1;
        Ok(())
    }

    fn pop_injected_report(&mut self) -> Option<[u8; WACOM_SPEN_REPORT_LEN]> {
        if self.inj_len == 0 {
            return None;
        }
        let raw = self.injected_reports[self.inj_head];
        self.inj_head = (self.inj_head + 1) % SPEN_QUEUE_CAP;
        self.inj_len -= 1;
        Some(raw)
    }

    /// Reads the live Hall-effect silo sensor register (`WACOM_SPEN_REG_HALL`) over I2C if present.
    pub fn poll_hall_sensor(&mut self) -> Result<SpenDockState, HalError> {
        if !self.i2c.is_hw_present() {
            return Ok(self.dock_state);
        }
        let mut hall = [0u8; 1];
        self.i2c
            .read_reg8(WACOM_SPEN_I2C_ADDR, WACOM_SPEN_REG_HALL, &mut hall)?;
        self.dock_state = if (hall[0] & 1) != 0 {
            SpenDockState::Docked
        } else {
            SpenDockState::Undocked
        };
        Ok(self.dock_state)
    }
}

impl HidHw for WacomSpenHw {
    fn hw_descriptor(&self) -> HidChipDescriptor {
        WACOM_SPEN_S25U_DESCRIPTOR
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        if self.i2c.is_hw_present() {
            // Wake EMR digitizer out of low-power sleep via WACOM_SPEN_REG_POWER = 0x01
            self.i2c
                .write(WACOM_SPEN_I2C_ADDR, &[WACOM_SPEN_REG_POWER, 0x01])?;
        }
        self.awake = true;
        self.initialized = true;
        Ok(())
    }

    fn hw_poll_stylus(&mut self) -> Result<Option<StylusSample>, HalError> {
        if !self.awake {
            return Ok(None);
        }
        let raw = if let Some(rep) = self.pop_injected_report() {
            rep
        } else if self.i2c.is_hw_present() {
            let mut buf = [0u8; WACOM_SPEN_REPORT_LEN];
            self.i2c
                .read_reg8(WACOM_SPEN_I2C_ADDR, WACOM_SPEN_REG_DATA, &mut buf)?;
            buf
        } else {
            return Ok(None);
        };

        let (dock, sample) = decode_wacom_emr_report(&raw)?;
        self.dock_state = dock;
        if sample.is_some() {
            self.samples_decoded = self.samples_decoded.saturating_add(1);
        }
        Ok(sample)
    }

    fn hw_set_power(&mut self, awake: bool) -> Result<(), HalError> {
        if self.i2c.is_hw_present() {
            let mode = if awake { 0x01 } else { 0x00 };
            self.i2c
                .write(WACOM_SPEN_I2C_ADDR, &[WACOM_SPEN_REG_POWER, mode])?;
        }
        self.awake = awake;
        Ok(())
    }
}
