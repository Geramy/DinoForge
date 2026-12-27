use crate::DriverMeta;
use crate::mmio::MmioRegion;
use drv_pci::rebar::VirtualMmioBridge;
use drv_pci::{EcamSpace, PciDevice};
use kernel_hal::{FrameAllocator, HalError, PageTable};

/// Shared bind context passed into every PCIe CRTP leaf driver.
pub struct PciBindCtx<'a, PT: PageTable, FA: FrameAllocator> {
    pub ecam: &'a EcamSpace,
    pub dev: &'a PciDevice,
    pub hhdm_offset: u64,
    pub mmio_bridge: &'a mut VirtualMmioBridge,
    pub pt: &'a mut PT,
    pub alloc: &'a mut FA,
}

/// CRTP PCIe driver matching & probing contract.
pub trait PciDriverHw: DriverMeta {
    const VENDOR_ID: u16;
    const DEVICE_IDS: &'static [u16];

    fn matches(dev: &PciDevice) -> bool {
        dev.vendor_id == Self::VENDOR_ID && Self::DEVICE_IDS.contains(&dev.device_id)
    }

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError>;
}

/// Shared VirtIO 1.0+ PCI MMIO transport eliminating duplicated capability parsing, feature
/// negotiation, and VirtQueue ring allocation across `virtio-blk`, `virtio-net`, and `virtio-gpu`.
pub struct VirtioPciTransport {
    pub common: MmioRegion,
    pub notify_base: u64,
    pub notify_mult: u32,
    pub device_cfg: MmioRegion,
}

pub struct VirtQueueMem {
    pub desc_virt: u64,
    pub avail_virt: u64,
    pub used_virt: u64,
    pub notify_virt: u64,
}

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

#[derive(Clone, Copy)]
struct CapLoc {
    bar: u8,
    offset: u32,
    length: u32,
    notify_mult: u32,
}

impl VirtioPciTransport {
    pub fn probe<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let mut common_cap: Option<CapLoc> = None;
        let mut notify_cap: Option<CapLoc> = None;
        let mut device_cap: Option<CapLoc> = None;

        let status = ctx.ecam.read16(ctx.dev.bdf, 0x06);
        if (status & (1 << 4)) == 0 {
            return Err(HalError::Unsupported);
        }
        let mut ptr = ctx.ecam.read8(ctx.dev.bdf, 0x34) & !0x3;
        let mut hops = 0usize;
        while ptr != 0 && hops < 48 {
            let cap_id = ctx.ecam.read8(ctx.dev.bdf, ptr as u16);
            if cap_id == 0x09 {
                let cfg_type = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 3);
                let bar = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 4);
                let offset = ctx.ecam.read32(ctx.dev.bdf, (ptr as u16) + 8);
                let length = ctx.ecam.read32(ctx.dev.bdf, (ptr as u16) + 12);
                let notify_mult = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG {
                    ctx.ecam.read32(ctx.dev.bdf, (ptr as u16) + 16)
                } else {
                    0
                };
                let loc = CapLoc {
                    bar,
                    offset,
                    length,
                    notify_mult,
                };
                match cfg_type {
                    VIRTIO_PCI_CAP_COMMON_CFG => common_cap = Some(loc),
                    VIRTIO_PCI_CAP_NOTIFY_CFG => notify_cap = Some(loc),
                    VIRTIO_PCI_CAP_DEVICE_CFG => device_cap = Some(loc),
                    _ => {}
                }
            }
            ptr = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 1) & !0x3;
            hops += 1;
        }

        let common_c = common_cap.ok_or(HalError::Unsupported)?;
        let notify_c = notify_cap.ok_or(HalError::Unsupported)?;
        let dev_c = device_cap.ok_or(HalError::Unsupported)?;

        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let common_phys = bar_phys(ctx.dev, common_c.bar)? + (common_c.offset as u64);
        let notify_phys = bar_phys(ctx.dev, notify_c.bar)? + (notify_c.offset as u64);
        let devcfg_phys = bar_phys(ctx.dev, dev_c.bar)? + (dev_c.offset as u64);

        let common_va = ctx.mmio_bridge.map_aperture(
            common_phys,
            (common_c.length as usize).max(64),
            false,
            ctx.pt,
            ctx.alloc,
        )?;
        let notify_va = ctx.mmio_bridge.map_aperture(
            notify_phys,
            (notify_c.length as usize).max(64),
            false,
            ctx.pt,
            ctx.alloc,
        )?;
        let devcfg_va = ctx.mmio_bridge.map_aperture(
            devcfg_phys,
            (dev_c.length as usize).max(64),
            false,
            ctx.pt,
            ctx.alloc,
        )?;

        Ok(Self {
            common: MmioRegion::new(common_va.as_u64()),
            notify_base: notify_va.as_u64(),
            notify_mult: notify_c.notify_mult,
            device_cfg: MmioRegion::new(devcfg_va.as_u64()),
        })
    }

    /// Resets the device and negotiates `desired_feat0` plus required `VIRTIO_F_VERSION_1`.
    /// Returns the actual negotiated feature bitmask for word 0.
    pub fn reset_and_negotiate(&self, desired_feat0: u32) -> Result<u32, HalError> {
        self.common.write8(0x14, 0);
        while self.common.read8(0x14) != 0 {
            core::hint::spin_loop();
        }
        self.common.write8(0x14, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

        self.common.write32(0x00, 0);
        let offered0 = self.common.read32(0x04);
        let negotiated0 = offered0 & desired_feat0;

        self.common.write32(0x08, 0);
        self.common.write32(0x0C, negotiated0);
        // Feature word 1 bit 0 = VIRTIO_F_VERSION_1 (bit 32)
        self.common.write32(0x08, 1);
        self.common.write32(0x0C, 1);

        self.common
            .write8(0x14, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
        if (self.common.read8(0x14) & STATUS_FEATURES_OK) == 0 {
            return Err(HalError::Unsupported);
        }
        Ok(negotiated0)
    }

    pub fn setup_queue<FA: FrameAllocator>(
        &self,
        queue_idx: u16,
        queue_size: u16,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<VirtQueueMem, HalError> {
        self.common.write16(0x16, queue_idx);
        let max_q = self.common.read16(0x18);
        if max_q < queue_size {
            return Err(HalError::Unsupported);
        }
        self.common.write16(0x18, queue_size);

        let desc_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let avail_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let used_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();

        let desc_virt = hhdm_offset + desc_phys;
        let avail_virt = hhdm_offset + avail_phys;
        let used_virt = hhdm_offset + used_phys;
        unsafe {
            core::ptr::write_bytes(desc_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(avail_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(used_virt as *mut u8, 0, 4096);
        }

        self.common.write64_lo_hi(0x20, desc_phys);
        self.common.write64_lo_hi(0x28, avail_phys);
        self.common.write64_lo_hi(0x30, used_phys);

        let notify_off = self.common.read16(0x1E) as u64;
        let notify_virt = self.notify_base + notify_off * (self.notify_mult as u64);
        self.common.write16(0x1C, 1);

        Ok(VirtQueueMem {
            desc_virt,
            avail_virt,
            used_virt,
            notify_virt,
        })
    }

    pub fn set_driver_ok(&self) {
        self.common.write8(
            0x14,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
    }
}

fn bar_phys(dev: &PciDevice, bar_idx: u8) -> Result<u64, HalError> {
    let idx = bar_idx as usize;
    if idx >= 6 {
        return Err(HalError::NotMapped);
    }
    let bar = dev.bars[idx].ok_or(HalError::NotMapped)?;
    if !bar.is_mmio || bar.base == 0 {
        return Err(HalError::NotMapped);
    }
    Ok(bar.base)
}
