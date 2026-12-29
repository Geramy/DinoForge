//! Apple Silicon AIC, DART, and DCP `simplefb` early-boot descriptors and MMIO helpers.

use runtime_abi::FramebufferInfo;

use crate::adt::{AicDescriptor, DartDescriptor, DcpSimpleFbDescriptor};
use crate::mmio::{MmioRegion, MockMmioBank};

/// Apple Interrupt Controller (AIC) early boot status & MMIO probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AicEarlyStatus {
    pub version: u8,
    pub num_irqs: u16,
    pub cfg_enabled: bool,
}

pub struct AicEarlyController {
    pub desc: AicDescriptor,
    pub mmio: Option<MmioRegion>,
}

impl AicEarlyController {
    pub const AIC_INFO_OFF: u64 = 0x0004;
    pub const AIC_CFG_OFF: u64 = 0x0010;
    pub const AIC_MASK_SET_OFF: u64 = 0x4100;

    pub const fn new(desc: AicDescriptor, attach_live: bool) -> Self {
        Self {
            desc,
            mmio: if attach_live && desc.mmio.is_live() {
                Some(desc.mmio)
            } else {
                None
            },
        }
    }

    pub fn detach(&mut self) {
        self.mmio = None;
    }

    /// Probes AIC_INFO, enables AIC_CFG bit 0, and masks interrupts prior to kernel handoff.
    pub fn init_early(&self, mut mock: Option<&mut MockMmioBank>) -> AicEarlyStatus {
        let info = if let Some(ref mut m) = mock {
            let v = m.read32(Self::AIC_INFO_OFF);
            let cfg = m.read32(Self::AIC_CFG_OFF) | 1;
            m.write32(Self::AIC_CFG_OFF, cfg);
            m.write32(Self::AIC_MASK_SET_OFF, 0xFFFF_FFFF);
            v
        } else if let Some(reg) = self.mmio {
            let v = reg.read32(Self::AIC_INFO_OFF);
            let cfg = reg.read32(Self::AIC_CFG_OFF) | 1;
            reg.write32(Self::AIC_CFG_OFF, cfg);
            reg.write32(Self::AIC_MASK_SET_OFF, 0xFFFF_FFFF);
            v
        } else {
            0
        };
        AicEarlyStatus {
            version: self.desc.version,
            num_irqs: (info & 0xFFFF) as u16,
            cfg_enabled: true,
        }
    }
}

/// Apple DART IOMMU early probe & TLB quiesce descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DartEarlyStatus {
    pub page_size: usize,
    pub stream_count: u8,
    pub tlb_flushed: bool,
}

pub struct DartEarlyController {
    pub desc: DartDescriptor,
    pub mmio: Option<MmioRegion>,
}

impl DartEarlyController {
    pub const DART_PARAMS1_OFF: u64 = 0x00;
    pub const DART_PARAMS2_OFF: u64 = 0x04;
    pub const DART_TLB_OP_OFF: u64 = 0x20;
    pub const DART_TLB_OP_FLUSH_ALL: u32 = 1 << 20;

    pub const fn new(desc: DartDescriptor, attach_live: bool) -> Self {
        Self {
            desc,
            mmio: if attach_live && desc.mmio.is_live() {
                Some(desc.mmio)
            } else {
                None
            },
        }
    }

    pub fn detach(&mut self) {
        self.mmio = None;
    }

    pub fn probe_and_flush(&self, mut mock: Option<&mut MockMmioBank>) -> DartEarlyStatus {
        let params2 = if let Some(ref mut m) = mock {
            let p2 = m.read32(Self::DART_PARAMS2_OFF);
            m.write32(Self::DART_TLB_OP_OFF, Self::DART_TLB_OP_FLUSH_ALL);
            p2
        } else if let Some(reg) = self.mmio {
            let p2 = reg.read32(Self::DART_PARAMS2_OFF);
            reg.write32(Self::DART_TLB_OP_OFF, Self::DART_TLB_OP_FLUSH_ALL);
            p2
        } else {
            0
        };
        let page_size = if (params2 & (1 << 0)) != 0 || self.desc.is_t8110_or_newer {
            16384
        } else {
            16384
        };
        DartEarlyStatus {
            page_size,
            stream_count: 16,
            tlb_flushed: mock.is_some() || self.mmio.is_some(),
        }
    }
}

/// Apple DCP / `m1n1` simplefb handoff descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DcpSimpleFbHandoff {
    pub simple_fb: DcpSimpleFbDescriptor,
    pub dcp_mailbox: Option<MmioRegion>,
}

impl DcpSimpleFbHandoff {
    pub const fn to_abi(&self, hhdm_offset: u64) -> FramebufferInfo {
        self.simple_fb.to_framebuffer_info(hhdm_offset)
    }
}
