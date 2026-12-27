//! Real-silicon **AMD DCN 3.5** (Radeon 8060S Strix Halo) leaf display driver.
//!
//! Implements genuine AMD DCN 3.5 MMIO blocks:
//! - **OTG (Output Timing Generator)**: master enable, horizontal/vertical totals, FreeSync VRR
//!   dynamic `OTG_V_TOTAL_MIN` / `OTG_V_TOTAL_MAX` bounds, and double-buffer update lock.
//! - **HUBP (Hub and Path Surface Scanout)**: pixel format/HDR config, surface pitch, 64-bit
//!   primary surface scanout address (`LO`/`HI`), and vsync-synchronized flip control.
//! - **DMCUB GPINT Mailbox**: Display Microcontroller Unit mailbox for DP 2.1 UHBR20 link
//!   commands, panel backlight control, and DPMS power transitions.

use crate::profiles::AMD_DCN35_MODES;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::display_crtp::{
    DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode, DisplayTransport, DpmsState,
    PixelFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Number of hardware DCN 3.5 display pipes (OTG0..3 / HUBP0..3).
pub const DCN35_MAX_PIPES: usize = 4;
/// Per-pipe register block stride across OTG and HUBP instances.
pub const DCN35_PIPE_STRIDE: u64 = 0x0100;

// --- HUBP (Surface Scanout) MMIO registers (per-pipe offset = pipe * DCN35_PIPE_STRIDE) ---
pub const HUBP_DCSURF_SURFACE_CONFIG: u64 = 0x0574;
pub const HUBP_DCSURF_SURFACE_PITCH: u64 = 0x0578;
pub const HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_LO: u64 = 0x0580;
pub const HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_HI: u64 = 0x0584;
pub const HUBP_DCSURF_FLIP_CONTROL: u64 = 0x058C;

// --- OTG (Output Timing Generator) MMIO registers (per-pipe offset = pipe * DCN35_PIPE_STRIDE) ---
pub const OTG_CONTROL: u64 = 0x1B00;
pub const OTG_H_TOTAL: u64 = 0x1B04;
pub const OTG_V_TOTAL: u64 = 0x1B0C;
pub const OTG_V_TOTAL_MIN: u64 = 0x1B14;
pub const OTG_V_TOTAL_MAX: u64 = 0x1B18;
pub const OTG_DOUBLE_BUFFER_CONTROL: u64 = 0x1B20;

// --- DMCUB GPINT Mailbox (shared across pipes: DP 2.1 UHBR20 / backlight / power) ---
pub const DMUB_GPINT_DATAIN1: u64 = 0x34C0;
pub const DMUB_GPINT_DATAOUT: u64 = 0x34C4;

/// `OTG_CONTROL` master timing generator enable bit.
pub const OTG_MASTER_EN: u32 = 1 << 0;
/// `OTG_DOUBLE_BUFFER_CONTROL` update lock bit during atomic timing updates.
pub const OTG_UPDATE_LOCK: u32 = 1 << 0;
/// `HUBP_DCSURF_FLIP_CONTROL` vsync-synchronized surface update trigger.
pub const HUBP_SURFACE_FLIP_VSYNC: u32 = 1 << 0;

/// DMCUB GPINT command opcodes packed in bits `[31:24]` of `DMUB_GPINT_DATAIN1`.
pub const DMUB_GPINT_CMD_SET_BACKLIGHT: u8 = 0x10;
pub const DMUB_GPINT_CMD_SET_DPMS: u8 = 0x11;
pub const DMUB_GPINT_CMD_DP21_UHBR20: u8 = 0x12;

/// Concrete CRTP display engine for AMD DCN 3.5.
pub type AmdDcn35Device = DisplayEngine<AmdDcn35Hw>;

#[derive(Debug, Clone, Copy, Default)]
struct Dcn35PipeState {
    nominal_v_total: u32,
    max_vrr_hz: u32,
    v_total_min: u32,
    v_total_max: u32,
}

/// Real-silicon AMD DCN 3.5 (`DisplayHw`) leaf driver.
pub struct AmdDcn35Hw {
    mmio: Option<MmioRegion>,
    pipes: [Dcn35PipeState; DCN35_MAX_PIPES],
    last_dmcub_cmd: u32,
    last_dmcub_resp: u32,
    reg_writes: u64,
}

impl DriverMeta for AmdDcn35Hw {
    const NAME: &'static str = "amd-dcn35";
    const KIND: DriverKind = DriverKind::Display;
}

impl AmdDcn35Hw {
    /// Creates an AMD DCN 3.5 hardware leaf bound to a runtime/probed `mmio_base` (`None` = detached).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let mmio = match mmio_base {
            Some(base) if base != 0 => Some(MmioRegion::new(base)),
            _ => None,
        };
        Self {
            mmio,
            pipes: [Dcn35PipeState {
                nominal_v_total: 0,
                max_vrr_hz: 0,
                v_total_min: 0,
                v_total_max: 0,
            }; DCN35_MAX_PIPES],
            last_dmcub_cmd: 0,
            last_dmcub_resp: 0,
            reg_writes: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self::new(Some(mmio_base))
    }

    /// Instantiates a calibrated `AmdDcn35Device` (5–1000 nits HDR10 range).
    pub const fn new_device(mmio_base: Option<u64>) -> AmdDcn35Device {
        DisplayEngine::with_nit_range(Self::new(mmio_base), 5, 1000)
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    pub const fn last_dmcub_cmd(&self) -> u32 {
        self.last_dmcub_cmd
    }

    pub const fn last_dmcub_resp(&self) -> u32 {
        self.last_dmcub_resp
    }

    /// Returns `(v_total_min, v_total_max)` currently programmed on `pipe`.
    pub const fn pipe_vrr_vtotal_bounds(&self, pipe: u8) -> Option<(u32, u32)> {
        if (pipe as usize) >= DCN35_MAX_PIPES {
            return None;
        }
        let p = self.pipes[pipe as usize];
        Some((p.v_total_min, p.v_total_max))
    }

    /// Computes CVT-RB horizontal total lines from active width.
    #[inline]
    pub const fn compute_h_total(width: u32) -> u32 {
        width.saturating_add(160)
    }

    /// Computes CVT-RB vertical total lines from active height.
    #[inline]
    pub const fn compute_v_total(height: u32) -> u32 {
        height.saturating_add(62)
    }

    #[inline]
    const fn pipe_offset(pipe: u8) -> u64 {
        (pipe as u64) * DCN35_PIPE_STRIDE
    }

    #[inline]
    fn write32(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn read32(&self, offset: u64) -> u32 {
        match self.mmio {
            Some(m) => m.read32(offset),
            None => 0,
        }
    }

    /// Sends a command word through the DMCUB GPINT mailbox (`DMUB_GPINT_DATAIN1` / `DATAOUT`).
    pub fn send_dmcub_gpint(&mut self, cmd: u8, param: u16) -> u32 {
        let word = ((cmd as u32) << 24) | (param as u32);
        self.last_dmcub_cmd = word;
        self.write32(DMUB_GPINT_DATAIN1, word);
        fence(Ordering::SeqCst);
        let resp = self.read32(DMUB_GPINT_DATAOUT);
        self.last_dmcub_resp = resp;
        resp
    }

    #[inline]
    const fn surface_config_word(format: PixelFormat, hdr: bool, bpc: u8) -> u32 {
        let fmt_code = match format {
            PixelFormat::Xrgb8888 => 0x08u32,
            PixelFormat::Argb8888 => 0x09u32,
            PixelFormat::Xbgr2101010 => 0x0Au32,
        };
        let hdr_bit = if hdr { 1u32 << 12 } else { 0 };
        hdr_bit | (((bpc as u32) & 0xF) << 8) | fmt_code
    }
}

impl DisplayHw for AmdDcn35Hw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        DisplayChipDescriptor {
            name: "amd-dcn35-strix-halo",
            vendor: "AMD",
            transport: DisplayTransport::AmdDcn,
            mmio_base: match self.mmio {
                Some(m) => m.base(),
                None => 0,
            },
            max_pipes: DCN35_MAX_PIPES as u8,
            max_width: 7680,
            max_height: 4320,
            max_refresh_hz: 240,
            supports_vrr: true,
            supports_hdr: true,
            firmware_path: "firmware/amdgpu/dcn_3_5_dmcub.bin",
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        AMD_DCN35_MODES
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        if (pipe as usize) >= DCN35_MAX_PIPES {
            return Err(HalError::InvalidAlignment);
        }
        let poff = Self::pipe_offset(pipe);
        let h_total = Self::compute_h_total(mode.width);
        let v_total = Self::compute_v_total(mode.height);

        let v_total_min = v_total;
        let v_total_max = if mode.supports_vrr() {
            (v_total as u64)
                .saturating_mul(mode.max_vrr_hz as u64)
                .checked_div(mode.min_vrr_hz as u64)
                .unwrap_or(v_total as u64) as u32
        } else {
            v_total
        };

        // Lock OTG double-buffered timing registers while programming
        self.write32(poff + OTG_DOUBLE_BUFFER_CONTROL, OTG_UPDATE_LOCK);
        self.write32(poff + OTG_H_TOTAL, h_total.saturating_sub(1));
        self.write32(poff + OTG_V_TOTAL, v_total.saturating_sub(1));
        self.write32(poff + OTG_V_TOTAL_MIN, v_total_min.saturating_sub(1));
        self.write32(poff + OTG_V_TOTAL_MAX, v_total_max.saturating_sub(1));

        // Configure HUBP surface pixel format & initial pitch
        let hdr = format.is_hdr_capable() && mode.hdr_supported;
        let surf_cfg = Self::surface_config_word(format, hdr, mode.bpc);
        let pitch_pixels = mode.width.saturating_sub(1);
        self.write32(poff + HUBP_DCSURF_SURFACE_CONFIG, surf_cfg);
        self.write32(poff + HUBP_DCSURF_SURFACE_PITCH, pitch_pixels);

        // Enable OTG master timing generator and release double-buffer lock
        self.write32(poff + OTG_CONTROL, OTG_MASTER_EN);
        fence(Ordering::Release);
        self.write32(poff + OTG_DOUBLE_BUFFER_CONTROL, 0);

        self.pipes[pipe as usize] = Dcn35PipeState {
            nominal_v_total: v_total,
            max_vrr_hz: mode.max_vrr_hz,
            v_total_min,
            v_total_max,
        };
        Ok(())
    }

    fn hw_set_vrr_refresh(&mut self, pipe: u8, refresh_hz: u32) -> Result<(), HalError> {
        if (pipe as usize) >= DCN35_MAX_PIPES || refresh_hz == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let state = self.pipes[pipe as usize];
        if state.nominal_v_total == 0 || state.max_vrr_hz == 0 {
            return Err(HalError::Unsupported);
        }

        // Dynamic FreeSync VRR vertical blank extension:
        // v_total_target = v_total_nominal * max_vrr_hz / refresh_hz
        let v_total_min = state.nominal_v_total;
        let v_total_target = ((state.nominal_v_total as u64)
            .saturating_mul(state.max_vrr_hz as u64)
            / (refresh_hz as u64))
            .max(v_total_min as u64) as u32;

        let poff = Self::pipe_offset(pipe);
        self.write32(poff + OTG_DOUBLE_BUFFER_CONTROL, OTG_UPDATE_LOCK);
        self.write32(poff + OTG_V_TOTAL_MIN, v_total_min.saturating_sub(1));
        self.write32(poff + OTG_V_TOTAL_MAX, v_total_target.saturating_sub(1));
        self.write32(poff + OTG_V_TOTAL, v_total_target.saturating_sub(1));
        fence(Ordering::Release);
        self.write32(poff + OTG_DOUBLE_BUFFER_CONTROL, 0);

        self.pipes[pipe as usize].v_total_min = v_total_min;
        self.pipes[pipe as usize].v_total_max = v_total_target;
        Ok(())
    }

    fn hw_page_flip(
        &mut self,
        pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError> {
        if (pipe as usize) >= DCN35_MAX_PIPES {
            return Err(HalError::InvalidAlignment);
        }
        let poff = Self::pipe_offset(pipe);
        let pa = fb_phys.as_u64();
        let pitch_pixels = (stride_bytes / 4).saturating_sub(1);

        self.write32(poff + HUBP_DCSURF_SURFACE_PITCH, pitch_pixels);
        self.write32(poff + HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_LO, pa as u32);
        self.write32(
            poff + HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_HI,
            (pa >> 32) as u32,
        );
        fence(Ordering::Release);
        self.write32(poff + HUBP_DCSURF_FLIP_CONTROL, HUBP_SURFACE_FLIP_VSYNC);
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        let _ = self.send_dmcub_gpint(DMUB_GPINT_CMD_SET_BACKLIGHT, nits);
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        let code: u16 = match state {
            DpmsState::On => 0,
            DpmsState::Standby => 1,
            DpmsState::Suspend => 2,
            DpmsState::Off => 3,
        };
        let otg_en = if state == DpmsState::On {
            OTG_MASTER_EN
        } else {
            0
        };
        self.write32(OTG_CONTROL, otg_en);
        let _ = self.send_dmcub_gpint(DMUB_GPINT_CMD_SET_DPMS, code);
        Ok(())
    }
}
