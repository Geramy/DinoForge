//! AMD GPU CRTP device leaf (`AmdGpuHw`, `AmdGpuDevice`, `DriverMeta`, `AccelHw`,
//! `bind_engine`, and staged bare-metal bringup pipeline).


mod classify;
mod hw;
mod init;
pub use hw::bind_engine;

use crate::firmware::{
    self, AmdFwKind, MP0_C2PMSG_35_OFF, MP0_C2PMSG_36_OFF, MP0_C2PMSG_37_OFF, PSP_C2P_CMD_SHIFT,
    PSP_C2P_RESP_READY, PSP_C2PMSG_35_REL_OFF, PSP_C2PMSG_36_REL_OFF, PSP_C2PMSG_37_REL_OFF,
    ParsedAmdFw, 
};
use crate::gpuvm::{
    GpuVmSpace, VmContextRegs,
};
use crate::ip_discovery::{
    HW_ID_PSP, IpDiscoveryTable, parse_ip_discovery,
    
};
use crate::mes::{
    AmdGpuFamily, 
    DEFAULT_GPUVM_ROOT_OFFSET, 
    
    
    MM_GRBM_STATUS_OFF, 
    
    
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelInfo};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable, PhysAddr};

pub struct AmdGpuHw {
    pub family: AmdGpuFamily,
    pub pci_device_id: u16,
    pub vram_bar_phys: u64,
    pub vram_bar_size: u64,
    pub doorbell: MmioRegion,
    pub mmio: MmioRegion,
    pub info: AccelInfo,
    pub gpuvm: GpuVmSpace,
    pub fw_loaded_mask: u32,
    pub ip_table: Option<IpDiscoveryTable>,
    pub(super) doorbell_size: usize,
    pub(super) mmio_size: usize,
    // Staged bare-metal DMA ring & completion state (zero when unbound / offline test mode)
    pub(super) hhdm_offset: u64,
    pub(super) ih_ring_phys: u64,
    pub(super) sdma_ring_phys: u64,
    pub(super) mqd_phys: u64,
    pub(super) aql_ring_phys: u64,
    pub(super) aql_ring_va: u64,
    pub(super) aql_wptr: u64,
    pub(super) wptr_va: u64,
    pub(super) fence_phys: u64,
    pub(super) fence_va: u64,
    pub(super) mes_ring_phys: u64,
    pub(super) pipeline_ready: bool,
    pub(super) last_queue_id: u16,
    pub(super) last_cmd_iova: u64,
    pub(super) last_cmd_len: u32,
    pub(super) completed_fence: u64,
}

pub type AmdGpuDevice<D> = AccelEngine<AmdGpuHw, D>;

impl DriverMeta for AmdGpuHw {
    const NAME: &'static str = "amdgpu-native";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AmdGpuHw {
    /// Constructs an `AmdGpuHw` instance from pre-mapped doorbell and MMIO apertures.
    ///
    /// Useful for bare-metal bring-up, virtual PCIe simulators, and host unit testing.
    pub fn from_mapped_bars(
        device_id: u16,
        vram_bar_phys: u64,
        vram_bar_size: u64,
        doorbell_va: u64,
        doorbell_size: usize,
        mmio_va: u64,
        mmio_size: usize,
    ) -> Self {
        let (family, info) = Self::classify_device(device_id);
        let root_phys = vram_bar_phys.saturating_add(DEFAULT_GPUVM_ROOT_OFFSET);
        Self {
            family,
            pci_device_id: device_id,
            vram_bar_phys,
            vram_bar_size,
            doorbell: MmioRegion::new(doorbell_va),
            mmio: MmioRegion::new(mmio_va),
            info,
            gpuvm: GpuVmSpace::new(root_phys, info.unified_memory),
            fw_loaded_mask: 0,
            ip_table: None,
            doorbell_size,
            mmio_size,
            hhdm_offset: 0,
            ih_ring_phys: 0,
            sdma_ring_phys: 0,
            mqd_phys: 0,
            aql_ring_phys: 0,
            aql_ring_va: 0,
            aql_wptr: 0,
            wptr_va: 0,
            fence_phys: 0,
            fence_va: 0,
            mes_ring_phys: 0,
            pipeline_ready: false,
            last_queue_id: 0,
            last_cmd_iova: 0,
            last_cmd_len: 0,
            completed_fence: 0,
        }
    }

    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?; // VRAM (ReBAR)
        let bar2 = ctx.dev.bars[2].ok_or(HalError::NotMapped)?; // Doorbell aperture
        let bar5 = ctx.dev.bars[5].ok_or(HalError::NotMapped)?; // MMIO register space

        let doorbell_size = (bar2.size as usize).clamp(4096, 64 * 1024);
        let mmio_size = (bar5.size as usize).clamp(4096, 512 * 1024);

        let doorbell_va = ctx.mmio_bridge.map_aperture(
            bar2.base,
            doorbell_size,
            true, // Write-Combining doorbell aperture
            ctx.pt,
            ctx.alloc,
        )?;
        let mmio_va = ctx.mmio_bridge.map_aperture(
            bar5.base,
            mmio_size,
            false, // Device-nGnRnE / UC register space
            ctx.pt,
            ctx.alloc,
        )?;

        Ok(Self::from_mapped_bars(
            ctx.dev.device_id,
            bar0.base,
            bar0.size,
            doorbell_va.as_u64(),
            doorbell_size,
            mmio_va.as_u64(),
            mmio_size,
        ))
    }

    pub fn grbm_status(&self) -> u32 {
        self.mmio.read32(MM_GRBM_STATUS_OFF)
    }

    pub const fn is_pipeline_ready(&self) -> bool {
        self.pipeline_ready
    }

    pub const fn aql_wptr(&self) -> u64 {
        self.aql_wptr
    }

    pub const fn fence_phys(&self) -> PhysAddr {
        PhysAddr::new(self.fence_phys)
    }

    fn apply_discovered_table(&mut self, table: IpDiscoveryTable) {
        if self.family == AmdGpuFamily::GenericIpDiscovery
            && let Some((family, isa_name, unified_memory)) = table.classify_gc_family()
        {
            self.family = family;
            self.info.isa_name = isa_name;
            if unified_memory {
                self.info.unified_memory = true;
            }
        }
        self.ip_table = Some(table);
    }

    /// Parses an AMD IP Discovery binary table and auto-classifies ANY RDNA (1–4) or CDNA (1–4) GPU
    /// purely from its hardware GC `(major, minor, rev)` IP version!
    pub fn load_discovery_table(&mut self, blob: &[u8]) -> Result<&IpDiscoveryTable, HalError> {
        let table = parse_ip_discovery(blob).ok_or(HalError::InvalidAlignment)?;
        self.apply_discovered_table(table);
        self.ip_table.as_ref().ok_or(HalError::NotMapped)
    }

    /// Validates a Linux `linux-firmware/amdgpu/*.bin` blob (including IEEE 802.3 CRC32)
    /// and records it in `fw_loaded_mask`.
    pub fn load_firmware_blob<'a>(
        &mut self,
        kind: AmdFwKind,
        blob: &'a [u8],
    ) -> Result<ParsedAmdFw<'a>, HalError> {
        let parsed = firmware::parse_linux_firmware(blob)?;
        if !parsed.verify_crc32() {
            return Err(HalError::InvalidAlignment);
        }
        self.fw_loaded_mask |= kind.bit_mask();
        Ok(parsed)
    }

    /// Programs `GCVM_CONTEXTx` base address & control registers and triggers a TLB flush
    /// (polling `VM_INVALIDATE_ENG17_ACK` when BAR5 MMIO is mapped).
    pub fn program_vm_context(&self, vmid: u8) -> VmContextRegs {
        self.gpuvm
            .program_and_invalidate_mmio(self.mmio, self.mmio_size, vmid, 100_000)
            .unwrap_or_else(|_| self.gpuvm.build_vm_context_regs(vmid))
    }

    /// Resolves `(MP0_C2PMSG_35, MP0_C2PMSG_36, MP0_C2PMSG_37)` BAR5 byte offsets using
    /// discovered `HW_ID_PSP` base when present, falling back to default GFX11/GFX12 offsets.
    fn psp_c2p_offsets(&self) -> (u64, u64, u64) {
        if let Some(base) = self
            .ip_table
            .as_ref()
            .and_then(|t| t.mmio_base_bytes(HW_ID_PSP, 0, 0))
        {
            (
                base + PSP_C2PMSG_35_REL_OFF,
                base + PSP_C2PMSG_36_REL_OFF,
                base + PSP_C2PMSG_37_REL_OFF,
            )
        } else {
            (MP0_C2PMSG_35_OFF, MP0_C2PMSG_36_OFF, MP0_C2PMSG_37_OFF)
        }
    }

    fn mmio_write_checked(&self, off: u64, val: u32) -> bool {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            self.mmio.write32(off, val);
            true
        } else {
            false
        }
    }

    fn mmio_read_checked(&self, off: u64) -> Option<u32> {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            Some(self.mmio.read32(off))
        } else {
            None
        }
    }

    /// Submits a single `PspGfxCmd` over `MP0_C2PMSG_36` (lo), `MP0_C2PMSG_37` (hi),
    /// and `MP0_C2PMSG_35` (cmd trigger), then polls `MP0_C2PMSG_35` for `PSP_C2P_RESP_READY`.
    fn submit_psp_c2p_cmd(
        &self,
        cmd_dma_phys: PhysAddr,
        cmd_id: u32,
        poll_limit: u32,
    ) -> Result<(), HalError> {
        let (off35, off36, off37) = self.psp_c2p_offsets();
        let pa = cmd_dma_phys.as_u64();
        let wrote36 = self.mmio_write_checked(off36, pa as u32);
        let wrote37 = self.mmio_write_checked(off37, (pa >> 32) as u32);
        fence(Ordering::Release);
        let wrote35 = self.mmio_write_checked(off35, (cmd_id & 0xFF) << PSP_C2P_CMD_SHIFT);

        if !(wrote35 && wrote36 && wrote37) {
            return Err(HalError::NotMapped);
        }

        for _ in 0..poll_limit.max(1) {
            if let Some(resp) = self.mmio_read_checked(off35) {
                if (resp & PSP_C2P_RESP_READY) != 0 {
                    // Bits [15:0] carry PSP error code (0 = success).
                    if (resp & 0xFFFF) != 0 {
                        return Err(HalError::Unsupported);
                    }
                    fence(Ordering::Acquire);
                    return Ok(());
                }
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

}
