//! Real-silicon **Apple Silicon DCP (Display Coprocessor)** leaf driver over RTKit v12.
//!
//! Communicates with the Apple Silicon DCP firmware over `kernel_driver_kit::rtkit_crtp::RtkitMailbox`
//! on application endpoint `DCP_RTKIT_EP = 0x25` using structured IOMFB commands:
//! - `DcpCommand::SetMode`: display timing + pixel format + HDR10/XDR pipe mode
//! - `DcpCommand::SwapSubmit`: 64-byte aligned surface physical/IOVA swap submission
//! - `DcpCommand::SetVrrRefresh`: ProMotion adaptive refresh (`24–120 Hz`)
//! - `DcpCommand::SetBacklightNits`: mini-LED / OLED XDR luminance up to `1600` nits HDR
//! - `DcpCommand::SetPowerState`: DCP IOMFB DPMS power state transition

use crate::profiles::APPLE_M5_MAX_DCP_MODES;
use kernel_driver_kit::display_crtp::{
    DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode, DisplayTransport, DpmsState,
    PixelFormat,
};
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, HELLO_ACK, IOP_PWR_STATE_ACK, RTKIT_MAX_VERSION, RTKIT_MIN_VERSION,
    RTKIT_PWR_STATE_ON, RtkitMailbox, RtkitMsg,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Apple Silicon DCP IOMFB RTKit application endpoint.
pub const DCP_RTKIT_EP: u8 = 0x25;
/// Maximum calibrated XDR peak luminance (nits) for Liquid Retina XDR panels.
pub const APPLE_DCP_MAX_NITS_HDR: u16 = 1600;
/// ProMotion VRR minimum/maximum refresh bounds (Hz).
pub const APPLE_DCP_PROMOTION_MIN_HZ: u32 = 24;
pub const APPLE_DCP_PROMOTION_MAX_HZ: u32 = 120;

/// Structured Apple DCP IOMFB RTKit command opcodes (encoded in `msg0[59:52]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DcpCommand {
    SetMode = 0x01,
    SwapSubmit = 0x02,
    SetVrrRefresh = 0x03,
    SetBacklightNits = 0x04,
    SetPowerState = 0x05,
}

impl DcpCommand {
    #[inline]
    pub const fn opcode(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_opcode(op: u8) -> Option<Self> {
        match op {
            0x01 => Some(Self::SetMode),
            0x02 => Some(Self::SwapSubmit),
            0x03 => Some(Self::SetVrrRefresh),
            0x04 => Some(Self::SetBacklightNits),
            0x05 => Some(Self::SetPowerState),
            _ => None,
        }
    }

    /// Encodes a DCP IOMFB command payload into an `RtkitMsg` targeted at `DCP_RTKIT_EP`.
    #[inline]
    pub const fn encode_msg(self, payload: u64) -> RtkitMsg {
        let msg0 = ((self as u64) << 52) | (payload & 0x000F_FFFF_FFFF_FFFF);
        RtkitMsg::new(DCP_RTKIT_EP, msg0)
    }
}

/// Concrete CRTP display engine for Apple Silicon DCP over RTKit.
pub type AppleDcpDevice = DisplayEngine<AppleDcpHw>;

/// Real-silicon Apple Silicon DCP (`DisplayHw`) leaf driver.
pub struct AppleDcpHw {
    mmio_base: u64,
    pub mailbox: RtkitMailbox,
    rtkit_version: u16,
    cmds_sent: u64,
    last_command: Option<DcpCommand>,
    last_nits: u16,
    last_vrr_hz: u32,
}

impl DriverMeta for AppleDcpHw {
    const NAME: &'static str = "apple-dcp";
    const KIND: DriverKind = DriverKind::Display;
}

impl AppleDcpHw {
    /// Creates an Apple DCP leaf bound to a probed/runtime ASC mailbox `mmio_base` (`None` = detached).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let raw_base = match mmio_base {
            Some(b) if b != 0 => b,
            _ => 0,
        };
        let mailbox = if raw_base != 0 {
            RtkitMailbox::new_mmio(raw_base)
        } else {
            RtkitMailbox::new_detached()
        };
        Self {
            mmio_base: raw_base,
            mailbox,
            rtkit_version: 0,
            cmds_sent: 0,
            last_command: None,
            last_nits: 0,
            last_vrr_hz: 120,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self::new(Some(mmio_base))
    }

    /// Instantiates a calibrated `AppleDcpDevice` (2–1600 nits Liquid Retina XDR HDR range).
    pub const fn new_device(mmio_base: Option<u64>) -> AppleDcpDevice {
        DisplayEngine::with_nit_range(Self::new(mmio_base), 2, APPLE_DCP_MAX_NITS_HDR)
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mailbox.is_live_mmio()
    }

    pub const fn rtkit_version(&self) -> u16 {
        self.rtkit_version
    }

    pub const fn cmds_sent(&self) -> u64 {
        self.cmds_sent
    }

    pub const fn last_command(&self) -> Option<DcpCommand> {
        self.last_command
    }

    pub const fn last_nits(&self) -> u16 {
        self.last_nits
    }

    pub const fn last_vrr_hz(&self) -> u32 {
        self.last_vrr_hz
    }

    /// Performs the RTKit v12 handshake and starts the `DCP_RTKIT_EP` (`0x25`) endpoint.
    pub fn boot_rtkit(&mut self, poll_limit: u32) -> Result<u16, HalError> {
        let limit = poll_limit.max(1);
        let auto = !self.mailbox.is_live_mmio()
            && self.mailbox.auto_reply()
            && self.mailbox.rx_pending() == 0;

        self.mailbox
            .send(RtkitMsg::hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION), limit)?;

        let hello_ack = if auto {
            RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION)
        } else {
            let msg = self.mailbox.recv_blocking(limit)?;
            if msg.endpoint() != EP_MGMT || msg.msg_type() != HELLO_ACK {
                return Err(HalError::Unsupported);
            }
            msg
        };
        let ack_min = (hello_ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((hello_ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.mailbox.send(RtkitMsg::epmap_ack(0, false), limit)?;
        self.mailbox
            .send(RtkitMsg::start_ep(DCP_RTKIT_EP, true), limit)?;
        self.mailbox
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), limit)?;

        if !auto {
            let pwr_ack = self.mailbox.recv_blocking(limit)?;
            if pwr_ack.endpoint() != EP_MGMT || pwr_ack.msg_type() != IOP_PWR_STATE_ACK {
                return Err(HalError::Unsupported);
            }
        }

        self.rtkit_version = negotiated;
        Ok(negotiated)
    }

    #[inline]
    fn send_dcp(&mut self, cmd: DcpCommand, payload: u64) -> Result<(), HalError> {
        self.mailbox.send(cmd.encode_msg(payload), 10_000)?;
        self.cmds_sent = self.cmds_sent.saturating_add(1);
        self.last_command = Some(cmd);
        Ok(())
    }

    #[inline]
    const fn format_code(fmt: PixelFormat) -> u64 {
        match fmt {
            PixelFormat::Xrgb8888 => 0,
            PixelFormat::Argb8888 => 1,
            PixelFormat::Xbgr2101010 => 2,
        }
    }
}

impl DisplayHw for AppleDcpHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        DisplayChipDescriptor {
            name: "apple-m5-max-dcp",
            vendor: "Apple",
            transport: DisplayTransport::AppleDcpRtkit,
            mmio_base: self.mmio_base,
            max_pipes: 6,
            max_width: 6016,
            max_height: 3384,
            max_refresh_hz: APPLE_DCP_PROMOTION_MAX_HZ,
            supports_vrr: true,
            supports_hdr: true,
            firmware_path: "firmware/apple/dcp_m5_max.bin",
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        APPLE_M5_MAX_DCP_MODES
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        let hdr_bit = if format.is_hdr_capable() && mode.hdr_supported {
            1u64 << 43
        } else {
            0
        };
        let payload = (((pipe as u64) & 0xF) << 44)
            | hdr_bit
            | ((Self::format_code(format) & 0x7) << 40)
            | (((mode.refresh_hz as u64) & 0x3FF) << 30)
            | (((mode.width as u64) & 0x7FFF) << 15)
            | ((mode.height as u64) & 0x7FFF);
        self.last_vrr_hz = mode.refresh_hz;
        self.send_dcp(DcpCommand::SetMode, payload)
    }

    fn hw_set_vrr_refresh(&mut self, pipe: u8, refresh_hz: u32) -> Result<(), HalError> {
        let clamped = refresh_hz.clamp(APPLE_DCP_PROMOTION_MIN_HZ, APPLE_DCP_PROMOTION_MAX_HZ);
        let payload = (((pipe as u64) & 0xF) << 32) | (clamped as u64);
        self.last_vrr_hz = clamped;
        self.send_dcp(DcpCommand::SetVrrRefresh, payload)
    }

    fn hw_page_flip(
        &mut self,
        pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError> {
        // Pack pipe [47:44], stride in 64B chunks [43:32], and 64B-aligned IOVA/phys [31:0]
        let aligned_addr = (fb_phys.as_u64() >> 6) & 0xFFFF_FFFF;
        let stride_blocks = ((stride_bytes as u64) >> 6) & 0xFFF;
        let payload = (((pipe as u64) & 0xF) << 44) | (stride_blocks << 32) | aligned_addr;
        self.send_dcp(DcpCommand::SwapSubmit, payload)
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        let clamped = nits.min(APPLE_DCP_MAX_NITS_HDR);
        let hdr_boost = if clamped > 1000 { 1u64 << 16 } else { 0 };
        self.last_nits = clamped;
        self.send_dcp(DcpCommand::SetBacklightNits, hdr_boost | (clamped as u64))
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        let pwr_state: u64 = match state {
            DpmsState::On => 2,      // IOMFB active power state
            DpmsState::Standby => 1, // Low-power idle / AOD
            DpmsState::Suspend => 1,
            DpmsState::Off => 0,     // Panel power off
        };
        self.send_dcp(DcpCommand::SetPowerState, pwr_state)
    }
}
