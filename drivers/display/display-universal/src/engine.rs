//! Universal Descriptor-Driven CRTP Display Hardware Leaf (`UniversalDisplayHw`) & Device Engine.

use crate::profiles::{
    APPLE_DCP_RTKIT_ENDPOINT, DCP_CMD_SET_BRIGHTNESS, DCP_CMD_SET_DPMS, DCP_CMD_SET_MODE,
    DCP_CMD_SET_VRR, DCP_CMD_SWAP_SUBMIT, DISP_REG_BRIGHTNESS_NITS, DISP_REG_DPMS_STATE,
    DISP_REG_PIPE_FB_HI, DISP_REG_PIPE_FB_LO, DISP_REG_PIPE_FLIP_DB, DISP_REG_PIPE_FMT_CTL,
    DISP_REG_PIPE_SIZE, DISP_REG_PIPE_STRIDE, DISP_REG_PIPE_STRIDE_B, DISP_REG_PIPE_VRR_HZ,
    lookup_by_name, nit_range_for, supported_modes_for,
};
use kernel_driver_kit::display_crtp::{
    DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode, DisplayTransport, DpmsState,
    PixelFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{RtkitMailbox, RtkitMsg};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Concrete universal CRTP display modesetting / VRR / scanout engine.
pub type UniversalDisplayDevice = DisplayEngine<UniversalDisplayHw>;

/// Descriptor-driven universal display hardware leaf (`impl DisplayHw`).
///
/// Transport behavior:
/// - `DisplayTransport::AmdDcn`, `QcomMdssDsi`, `UefiGop`, `VirtioGpu`: programs per-pipe
///   scanout geometry, pixel format, VRR target Hz, framebuffer physical address/stride,
///   flip commit doorbell, brightness nits, and DPMS via MMIO (or safe detached mode).
/// - `DisplayTransport::AppleDcpRtkit`: dispatches structured DCP commands (`SET_MODE`, `SET_VRR`,
///   `SWAP_SUBMIT`, `SET_BRIGHTNESS`, `SET_DPMS`) over `rtkit_crtp::RtkitMailbox`.
pub struct UniversalDisplayHw {
    descriptor: &'static DisplayChipDescriptor,
    modes: &'static [DisplayMode],
    mmio: Option<MmioRegion>,
    rtkit: Option<RtkitMailbox>,
    reg_writes: u64,
    last_pipe: u8,
    last_mode: Option<DisplayMode>,
    last_format: PixelFormat,
    last_vrr_hz: u32,
    last_fb_phys: PhysAddr,
    last_stride_bytes: u32,
    last_brightness_nits: u16,
    last_dpms: DpmsState,
}

impl DriverMeta for UniversalDisplayHw {
    const NAME: &'static str = "display-universal";
    const KIND: DriverKind = DriverKind::Display;
}

impl UniversalDisplayHw {
    /// Creates a new `UniversalDisplayHw` driven by `descriptor` and optional mapped MMIO/mailbox base.
    pub fn new(descriptor: &'static DisplayChipDescriptor, mmio_virt: Option<u64>) -> Self {
        let (mmio, rtkit) = match descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                (None, Some(RtkitMailbox::from_optional_mmio(mmio_virt)))
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => (mmio_virt.map(MmioRegion::new), None),
        };
        Self {
            descriptor,
            modes: supported_modes_for(descriptor),
            mmio,
            rtkit,
            reg_writes: 0,
            last_pipe: 0,
            last_mode: None,
            last_format: PixelFormat::Xrgb8888,
            last_vrr_hz: 60,
            last_fb_phys: PhysAddr::new(0),
            last_stride_bytes: 0,
            last_brightness_nits: 0,
            last_dpms: DpmsState::On,
        }
    }

    /// Creates a detached instance safe for unit tests and pre-MMIO bring-up.
    pub fn new_detached(descriptor: &'static DisplayChipDescriptor) -> Self {
        Self::new(descriptor, None)
    }

    /// Creates a live MMIO/mailbox-attached instance targeting `mmio_virt`.
    pub fn new_mmio(descriptor: &'static DisplayChipDescriptor, mmio_virt: u64) -> Self {
        Self::new(descriptor, Some(mmio_virt))
    }

    pub const fn descriptor_ref(&self) -> &'static DisplayChipDescriptor {
        self.descriptor
    }

    pub const fn is_mmio_attached(&self) -> bool {
        match self.rtkit {
            Some(ref mbox) => mbox.is_live_mmio(),
            None => self.mmio.is_some(),
        }
    }

    pub const fn rtkit_mailbox(&self) -> Option<&RtkitMailbox> {
        self.rtkit.as_ref()
    }

    pub fn rtkit_mailbox_mut(&mut self) -> Option<&mut RtkitMailbox> {
        self.rtkit.as_mut()
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    pub const fn last_pipe(&self) -> u8 {
        self.last_pipe
    }

    pub const fn last_mode(&self) -> Option<DisplayMode> {
        self.last_mode
    }

    pub const fn last_format(&self) -> PixelFormat {
        self.last_format
    }

    pub const fn last_vrr_hz(&self) -> u32 {
        self.last_vrr_hz
    }

    pub const fn last_fb_phys(&self) -> PhysAddr {
        self.last_fb_phys
    }

    pub const fn last_stride_bytes(&self) -> u32 {
        self.last_stride_bytes
    }

    pub const fn last_brightness_nits(&self) -> u16 {
        self.last_brightness_nits
    }

    pub const fn last_dpms(&self) -> DpmsState {
        self.last_dpms
    }

    #[inline]
    fn write_reg(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn send_dcp_cmd(&mut self, opcode: u8, payload: u64) -> Result<(), HalError> {
        if let Some(ref mut mbox) = self.rtkit {
            let msg0 = ((opcode as u64) << 52) | (payload & 0x000F_FFFF_FFFF_FFFF);
            mbox.send(RtkitMsg::new(APPLE_DCP_RTKIT_ENDPOINT, msg0), 10_000)?;
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
        Ok(())
    }

    #[inline]
    const fn pipe_base(pipe: u8) -> u64 {
        (pipe as u64) * DISP_REG_PIPE_STRIDE
    }

    #[inline]
    const fn format_code(fmt: PixelFormat) -> u32 {
        match fmt {
            PixelFormat::Xrgb8888 => 0,
            PixelFormat::Argb8888 => 1,
            PixelFormat::Xbgr2101010 => 2,
        }
    }

    #[inline]
    const fn dpms_code(state: DpmsState) -> u32 {
        match state {
            DpmsState::On => 0,
            DpmsState::Standby => 1,
            DpmsState::Suspend => 2,
            DpmsState::Off => 3,
        }
    }
}

impl DisplayHw for UniversalDisplayHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        *self.descriptor
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        self.modes
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        self.last_pipe = pipe;
        self.last_mode = Some(mode);
        self.last_format = format;
        self.last_vrr_hz = mode.refresh_hz;

        match self.descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                let payload = ((pipe as u64 & 0xF) << 44)
                    | ((Self::format_code(format) as u64 & 0xF) << 40)
                    | (((mode.refresh_hz as u64) & 0x3FF) << 30)
                    | (((mode.width as u64) & 0x7FFF) << 15)
                    | ((mode.height as u64) & 0x7FFF);
                self.send_dcp_cmd(DCP_CMD_SET_MODE, payload)?;
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => {
                let base = Self::pipe_base(pipe);
                let size_word = ((mode.width & 0xFFFF) << 16) | (mode.height & 0xFFFF);
                let hdr_bit = if format.is_hdr_capable() && mode.hdr_supported {
                    1u32 << 16
                } else {
                    0
                };
                let fmt_word = hdr_bit | ((mode.bpc as u32) << 8) | Self::format_code(format);
                self.write_reg(base + DISP_REG_PIPE_SIZE, size_word);
                self.write_reg(base + DISP_REG_PIPE_FMT_CTL, fmt_word);
                self.write_reg(base + DISP_REG_PIPE_VRR_HZ, mode.refresh_hz);
            }
        }
        Ok(())
    }

    fn hw_set_vrr_refresh(&mut self, pipe: u8, refresh_hz: u32) -> Result<(), HalError> {
        self.last_pipe = pipe;
        self.last_vrr_hz = refresh_hz;
        match self.descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                let payload = ((pipe as u64 & 0xF) << 32) | (refresh_hz as u64);
                self.send_dcp_cmd(DCP_CMD_SET_VRR, payload)?;
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => {
                let base = Self::pipe_base(pipe);
                self.write_reg(base + DISP_REG_PIPE_VRR_HZ, refresh_hz);
            }
        }
        Ok(())
    }

    fn hw_page_flip(
        &mut self,
        pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError> {
        self.last_pipe = pipe;
        self.last_fb_phys = fb_phys;
        self.last_stride_bytes = stride_bytes;

        match self.descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                // Pack 64B-aligned IOVA/phys tag + pipe into DCP swap submission message
                let aligned_addr = (fb_phys.as_u64() >> 6) & 0x0000_0FFF_FFFF_FFFF;
                let payload = ((pipe as u64 & 0xF) << 44) | aligned_addr;
                self.send_dcp_cmd(DCP_CMD_SWAP_SUBMIT, payload)?;
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => {
                let base = Self::pipe_base(pipe);
                let addr = fb_phys.as_u64();
                self.write_reg(base + DISP_REG_PIPE_FB_LO, addr as u32);
                self.write_reg(base + DISP_REG_PIPE_FB_HI, (addr >> 32) as u32);
                self.write_reg(base + DISP_REG_PIPE_STRIDE_B, stride_bytes);
                self.write_reg(base + DISP_REG_PIPE_FLIP_DB, 1);
            }
        }
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        self.last_brightness_nits = nits;
        match self.descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                self.send_dcp_cmd(DCP_CMD_SET_BRIGHTNESS, nits as u64)?;
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => {
                self.write_reg(DISP_REG_BRIGHTNESS_NITS, nits as u32);
            }
        }
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        self.last_dpms = state;
        let code = Self::dpms_code(state);
        match self.descriptor.transport {
            DisplayTransport::AppleDcpRtkit => {
                self.send_dcp_cmd(DCP_CMD_SET_DPMS, code as u64)?;
            }
            DisplayTransport::AmdDcn
            | DisplayTransport::QcomMdssDsi
            | DisplayTransport::UefiGop
            | DisplayTransport::VirtioGpu => {
                self.write_reg(DISP_REG_DPMS_STATE, code);
            }
        }
        Ok(())
    }
}

/// Instantiates a `UniversalDisplayDevice` from a static `DisplayChipDescriptor` using its calibrated nit range.
pub fn open_display_device(
    descriptor: &'static DisplayChipDescriptor,
    mmio_virt: Option<u64>,
) -> UniversalDisplayDevice {
    let (min_nits, max_nits) = nit_range_for(descriptor);
    DisplayEngine::with_nit_range(UniversalDisplayHw::new(descriptor, mmio_virt), min_nits, max_nits)
}

/// Looks up a display chip descriptor by profile name and instantiates a `UniversalDisplayDevice`.
pub fn open_display_by_name(name: &str, mmio_virt: Option<u64>) -> Option<UniversalDisplayDevice> {
    let desc = lookup_by_name(name)?;
    Some(open_display_device(desc, mmio_virt))
}
