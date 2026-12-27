//! AMD GPU CRTP device leaf (`AmdGpuHw`, `AmdGpuDevice`, `DriverMeta`, `AccelHw`,
//! `bind_engine`, and staged bare-metal bringup pipeline).

use crate::firmware::{
    self, AmdFwKind, MP0_C2PMSG_35_OFF, MP0_C2PMSG_36_OFF, MP0_C2PMSG_37_OFF, PSP_C2P_CMD_SHIFT,
    PSP_C2P_RESP_READY, PSP_C2PMSG_35_REL_OFF, PSP_C2PMSG_36_REL_OFF, PSP_C2PMSG_37_REL_OFF,
    ParsedAmdFw, PspBootSequence, PspGfxCmd,
};
use crate::gpuvm::{
    GpuVmSpace, MM_GCVM_INVALIDATE_ENG17_ACK_OFF, MM_GCVM_INVALIDATE_ENG17_REQ_OFF, VmContextRegs,
};
use crate::ip_discovery::{
    HW_ID_IH, HW_ID_MES, HW_ID_PSP, HW_ID_SDMA0, IpDiscoveryTable, parse_ip_discovery,
    read_discovery_from_vram,
};
use crate::mes::{
    AMD_VENDOR_ID, AQL_RING_SLOTS, AmdArchCaps, AmdGpuFamily, AmdLineage,
    DEFAULT_GPUVM_ROOT_OFFSET, DEFAULT_IH_MMIO_BASE, DEFAULT_SDMA0_MMIO_BASE, HwPipelineConfig,
    HwPipelineReport, IH_DOORBELL_RPTR_REL, IH_RB_BASE_HI_REL, IH_RB_BASE_REL, IH_RB_CNTL_REL,
    IH_RB_RPTR_REL, IH_RB_WPTR_ADDR_HI_REL, IH_RB_WPTR_ADDR_LO_REL, IH_RB_WPTR_REL,
    MES_DOORBELL_SLOT, MM_GRBM_STATUS_OFF, PCI_CLASS_ACCELERATOR, PCI_CLASS_DISPLAY,
    QueueScheduler, SDMA_QUEUE0_DOORBELL_REL, SDMA_QUEUE0_RB_BASE_HI_REL, SDMA_QUEUE0_RB_BASE_REL,
    SDMA_QUEUE0_RB_CNTL_REL, SDMA_QUEUE0_RB_RPTR_ADDR_HI_REL, SDMA_QUEUE0_RB_RPTR_ADDR_LO_REL,
};
use crate::queues::{Gfx9ComputeMqd, HsaAqlDispatchPacket, MesAddQueuePacket, V11ComputeMqd};
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable, PhysAddr};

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
    doorbell_size: usize,
    mmio_size: usize,
    // Staged bare-metal DMA ring & completion state (zero when unbound / offline test mode)
    hhdm_offset: u64,
    ih_ring_phys: u64,
    sdma_ring_phys: u64,
    mqd_phys: u64,
    aql_ring_phys: u64,
    aql_ring_va: u64,
    aql_wptr: u64,
    wptr_va: u64,
    fence_phys: u64,
    fence_va: u64,
    mes_ring_phys: u64,
    pipeline_ready: bool,
    last_queue_id: u16,
    last_cmd_iova: u64,
    last_cmd_len: u32,
    completed_fence: u64,
}

pub type AmdGpuDevice<D> = AccelEngine<AmdGpuHw, D>;

impl DriverMeta for AmdGpuHw {
    const NAME: &'static str = "amdgpu-native";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AmdGpuHw {
    /// Matches ANY AMD RDNA display/3D GPU (`class 0x03`) OR headless CDNA compute accelerator
    /// (`class 0x12`, e.g., Instinct MI100/MI250X/MI300X/MI350X), letting PCI ID + hardware
    /// IP Discovery determine exact lineage, scheduler, SDMA version, and ISA.
    pub fn matches_pci(dev: &PciDevice) -> bool {
        dev.vendor_id == AMD_VENDOR_ID
            && (dev.class_code == PCI_CLASS_DISPLAY || dev.class_code == PCI_CLASS_ACCELERATOR)
    }

    pub fn arch_caps(&self) -> AmdArchCaps {
        self.family.arch_caps()
    }

    pub fn classify_device(device_id: u16) -> (AmdGpuFamily, AccelInfo) {
        match device_id {
            // --- RDNA 1 (Navi 10 / 12 / 14) ---
            0x7310 | 0x731F | 0x7340 => (
                AmdGpuFamily::Rdna1Gfx1010,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1010",
                    kind: AccelKind::Gpu,
                    vram_bytes: 8 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 40,
                    max_queues: 16,
                    rebar_supported: true,
                },
            ),
            // --- RDNA 2 (Sienna Cichlid / Navy Flounder / Dimgrey Cavefish) ---
            0x73A5 | 0x73BF | 0x73DF | 0x73FF => (
                AmdGpuFamily::Rdna2Gfx1030,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1030",
                    kind: AccelKind::Gpu,
                    vram_bytes: 16 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 80,
                    max_queues: 16,
                    rebar_supported: true,
                },
            ),
            // --- RDNA 3 (Navi 31 / 32 / 33 & Phoenix/Hawk Point APU) ---
            0x744C | 0x747E | 0x7480 => (
                AmdGpuFamily::Rdna3Gfx1100,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1100",
                    kind: AccelKind::Gpu,
                    vram_bytes: 24 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 96,
                    max_queues: 32,
                    rebar_supported: true,
                },
            ),
            // --- RDNA 3.5 (Strix Point APU) ---
            0x150E => (
                AmdGpuFamily::Rdna35Gfx1150,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1150",
                    kind: AccelKind::Gpu,
                    vram_bytes: 16 * 1024 * 1024 * 1024,
                    unified_memory: true,
                    compute_units: 16,
                    max_queues: 16,
                    rebar_supported: true,
                },
            ),
            // --- RDNA 3.5 (Strix Halo, Ryzen AI Max+ 395, Radeon 8060S, 40 CU unified LPDDR5X) ---
            0x1586 => (
                AmdGpuFamily::StrixHaloGfx1151,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1151",
                    kind: AccelKind::Gpu,
                    vram_bytes: 64 * 1024 * 1024 * 1024,
                    unified_memory: true,
                    compute_units: 40,
                    max_queues: 16,
                    rebar_supported: true,
                },
            ),
            // --- RDNA 4 (Navi 48: RX 9070 XT / Radeon AI PRO R9700, gfx1201, large ReBAR) ---
            0x7550 | 0x7551 => (
                AmdGpuFamily::Rdna4Gfx1201,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx1201",
                    kind: AccelKind::Gpu,
                    vram_bytes: 32 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 64,
                    max_queues: 32,
                    rebar_supported: true,
                },
            ),
            // --- CDNA 1 (Instinct MI100, Arcturus, gfx908, HBM2, MFMA) ---
            0x738C | 0x738E => (
                AmdGpuFamily::Cdna1Gfx908,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx908",
                    kind: AccelKind::Gpu,
                    vram_bytes: 32 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 120,
                    max_queues: 32,
                    rebar_supported: true,
                },
            ),
            // --- CDNA 2 (Instinct MI210 / MI250 / MI250X, Aldebaran, gfx90a, HBM2e, XGMI) ---
            0x7408 | 0x740C | 0x740F => (
                AmdGpuFamily::Cdna2Gfx90a,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx90a",
                    kind: AccelKind::Gpu,
                    vram_bytes: 64 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 110,
                    max_queues: 32,
                    rebar_supported: true,
                },
            ),
            // --- CDNA 3 (Instinct MI300A unified HBM3 APU) ---
            0x74A0 => (
                AmdGpuFamily::Cdna3Gfx942,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx942",
                    kind: AccelKind::Gpu,
                    vram_bytes: 128 * 1024 * 1024 * 1024,
                    unified_memory: true,
                    compute_units: 228,
                    max_queues: 64,
                    rebar_supported: true,
                },
            ),
            // --- CDNA 3 (Instinct MI300X / MI325X, gfx942, 8-XCD, HBM3/HBM3e) ---
            0x74A1 | 0x74A5 | 0x74A9 => (
                AmdGpuFamily::Cdna3Gfx942,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx942",
                    kind: AccelKind::Gpu,
                    vram_bytes: 192 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 304,
                    max_queues: 64,
                    rebar_supported: true,
                },
            ),
            // --- CDNA 4 (Instinct MI350X / MI355X, gfx950, 8-XCD, FP4/FP6/FP8 MFMA, 288 GiB HBM3e) ---
            0x75A0 | 0x75A3 => (
                AmdGpuFamily::Cdna4Gfx950,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "gfx950",
                    kind: AccelKind::Gpu,
                    vram_bytes: 288 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 256,
                    max_queues: 64,
                    rebar_supported: true,
                },
            ),
            _ => (
                AmdGpuFamily::GenericIpDiscovery,
                AccelInfo {
                    vendor: "AMD",
                    isa_name: "amd-ip-discovery",
                    kind: AccelKind::Gpu,
                    vram_bytes: 16 * 1024 * 1024 * 1024,
                    unified_memory: false,
                    compute_units: 32,
                    max_queues: 16,
                    rebar_supported: true,
                },
            ),
        }
    }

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

    /// Executes the full real staged bare-metal AMD GPU bringup pipeline:
    ///
    /// 1. **IP Discovery**: reads IP Discovery from VRAM (`vram_size - 64 KiB`) or supplied blob.
    /// 2. **PSP Firmware Upload**: verifies IEEE 802.3 CRC32 for each blob, copies ucode into
    ///    physical DMA frames, and submits `LOAD_TOC` -> `SETUP_TMR` -> `LOAD_IP_FW` via
    ///    `MP0_C2PMSG_35/36/37` polling for PSP completion.
    /// 3. **IH Ring Setup**: allocates 4 KiB IH DMA ring and programs IH MMIO registers.
    /// 4. **SDMA Ring Setup**: allocates 4 KiB SDMA0 DMA ring and programs SDMA0 MMIO registers.
    /// 5. **GPUVM Root Programming**: binds physical 4-level GMC v11/v12 page tables via
    ///    `FrameAllocator`, seeds PT frame reserve, writes `MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32/HI32`,
    ///    and polls `VM_INVALIDATE_ENG17_ACK`.
    /// 6. **MQD + MES `ADD_QUEUE`**: allocates 4 KiB AQL ring, MQD (`V11ComputeMqd` or `Gfx9ComputeMqd`),
    ///    WPTR/RPTR/Fence completion DMA page, and MES submission ring; submits 256-byte
    ///    `MesAddQueuePacket::new_compute_aql`, rings MES doorbell, and polls `MES_API_STATUS`
    ///    completion fence in DMA RAM.
    pub fn init_hardware_pipeline<FA: FrameAllocator>(
        &mut self,
        cfg: &HwPipelineConfig<'_>,
        alloc: &mut FA,
    ) -> Result<HwPipelineReport, HalError> {
        let hhdm = cfg.hhdm_offset;
        self.hhdm_offset = hhdm;
        let poll_limit = cfg.poll_limit.max(1);

        // Stage 1: IP Discovery (VRAM top-of-memory or explicit blob)
        let table = if let Some(vram_mmio) = cfg.vram_mmio {
            read_discovery_from_vram(vram_mmio, self.vram_bar_size).ok_or(HalError::NotMapped)?
        } else if let Some(blob) = cfg.discovery_blob {
            parse_ip_discovery(blob).ok_or(HalError::InvalidAlignment)?
        } else if let Some(existing) = self.ip_table {
            existing
        } else {
            return Err(HalError::NotMapped);
        };
        let ip_count = table.len();
        self.apply_discovered_table(table);

        // Stage 2: PSP TOC / TMR / IP firmware DMA upload via MP0_C2PMSG_35/36/37
        let mut psp_seq = PspBootSequence::new();
        let mut toc_staged = false;
        let mut ip_fw_entries: [(AmdFwKind, PhysAddr, u32); 8] =
            [(AmdFwKind::GcPfp, PhysAddr::new(0), 0); 8];
        let mut ip_fw_count = 0usize;

        for &(kind, blob) in cfg.firmware_blobs {
            let parsed = self.load_firmware_blob(kind, blob)?;
            let pages = parsed.ucode.len().div_ceil(4096).max(1);
            let fw_phys = if pages == 1 {
                alloc.alloc_frame()
            } else {
                alloc.alloc_contiguous(pages)
            }
            .ok_or(HalError::OutOfMemory)?;
            let fw_va = hhdm.wrapping_add(fw_phys.as_u64()) as *mut u8;
            unsafe {
                core::ptr::write_bytes(fw_va, 0, pages * 4096);
                core::ptr::copy_nonoverlapping(parsed.ucode.as_ptr(), fw_va, parsed.ucode.len());
            }
            if matches!(kind, AmdFwKind::PspToc) {
                psp_seq.push_load_toc(fw_phys, parsed.ucode.len() as u32)?;
                toc_staged = true;
            } else if ip_fw_count < ip_fw_entries.len() {
                ip_fw_entries[ip_fw_count] = (kind, fw_phys, parsed.ucode.len() as u32);
                ip_fw_count += 1;
            }
        }
        if !toc_staged {
            // Allocate minimal TOC descriptor page if caller didn't pass an explicit TOC blob
            let toc_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            psp_seq.push_load_toc(toc_phys, 4096)?;
        }
        psp_seq.push_setup_tmr(cfg.tmr_phys, cfg.tmr_size)?;
        for &(kind, phys, sz) in &ip_fw_entries[..ip_fw_count] {
            psp_seq.push_load_ip_fw(kind, phys, sz)?;
        }

        // Write PspGfxCmd descriptors to a DMA page and trigger MP0_C2PMSG_35/36/37
        let psp_cmd_page = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let psp_cmd_va = hhdm.wrapping_add(psp_cmd_page.as_u64()) as *mut PspGfxCmd;
        let psp_cmds_executed = psp_seq.len();
        for (idx, cmd) in psp_seq.commands().iter().enumerate() {
            let entry_phys =
                PhysAddr::new(psp_cmd_page.as_u64() + (idx * size_of::<PspGfxCmd>()) as u64);
            unsafe {
                core::ptr::write_volatile(psp_cmd_va.add(idx), *cmd);
            }
            fence(Ordering::Release);
            self.submit_psp_c2p_cmd(entry_phys, cmd.cmd_id, poll_limit)?;
        }

        // Stage 3: IH Ring Setup
        let ih_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ih_wptr_phys = PhysAddr::new(ih_ring_phys.as_u64() + 3072);
        unsafe {
            core::ptr::write_bytes(hhdm.wrapping_add(ih_ring_phys.as_u64()) as *mut u8, 0, 4096);
        }
        let ih_base = self
            .ip_table
            .as_ref()
            .and_then(|t| t.mmio_base_bytes(HW_ID_IH, 0, 0))
            .unwrap_or(DEFAULT_IH_MMIO_BASE);
        self.mmio_write_checked(ih_base + IH_RB_BASE_REL, (ih_ring_phys.as_u64() >> 8) as u32);
        self.mmio_write_checked(
            ih_base + IH_RB_BASE_HI_REL,
            (ih_ring_phys.as_u64() >> 40) as u32,
        );
        self.mmio_write_checked(ih_base + IH_RB_WPTR_ADDR_LO_REL, ih_wptr_phys.as_u64() as u32);
        self.mmio_write_checked(
            ih_base + IH_RB_WPTR_ADDR_HI_REL,
            (ih_wptr_phys.as_u64() >> 32) as u32,
        );
        self.mmio_write_checked(ih_base + IH_RB_RPTR_REL, 0);
        self.mmio_write_checked(ih_base + IH_RB_WPTR_REL, 0);
        self.mmio_write_checked(ih_base + IH_DOORBELL_RPTR_REL, (1 << 28) | (60 << 2));
        // Enable IH ring (RB_ENABLE | WPTR_WRITEBACK_ENABLE | RB_SIZE = 4 KiB)
        self.mmio_write_checked(ih_base + IH_RB_CNTL_REL, (1 << 0) | (1 << 4) | (9 << 1));
        self.ih_ring_phys = ih_ring_phys.as_u64();

        // Stage 4: SDMA0 Ring Setup
        let sdma_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let sdma_rptr_phys = PhysAddr::new(sdma_ring_phys.as_u64() + 3072);
        unsafe {
            core::ptr::write_bytes(
                hhdm.wrapping_add(sdma_ring_phys.as_u64()) as *mut u8,
                0,
                4096,
            );
        }
        let sdma_base = self
            .ip_table
            .as_ref()
            .and_then(|t| t.mmio_base_bytes(HW_ID_SDMA0, 0, 0))
            .unwrap_or(DEFAULT_SDMA0_MMIO_BASE);
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_BASE_REL,
            (sdma_ring_phys.as_u64() >> 8) as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_BASE_HI_REL,
            (sdma_ring_phys.as_u64() >> 40) as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_RPTR_ADDR_LO_REL,
            sdma_rptr_phys.as_u64() as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_RPTR_ADDR_HI_REL,
            (sdma_rptr_phys.as_u64() >> 32) as u32,
        );
        self.mmio_write_checked(sdma_base + SDMA_QUEUE0_DOORBELL_REL, (1 << 28) | (61 << 2));
        self.mmio_write_checked(sdma_base + SDMA_QUEUE0_RB_CNTL_REL, (1 << 0) | (9 << 1));
        self.sdma_ring_phys = sdma_ring_phys.as_u64();

        // Stage 5: GPUVM 4-level Physical Page-Table Root Programming + TLB Invalidate Poll
        let gpuvm_root_phys = self.gpuvm.bind_physical_tables(alloc, hhdm)?;
        let _ = self.gpuvm.seed_physical_pt_frames(alloc, 8)?;
        self.gpuvm
            .program_and_invalidate_mmio(self.mmio, self.mmio_size, 0, poll_limit)?;

        // Stage 6: AQL Ring + MQD + Completion Fence DMA Page + MES ADD_QUEUE
        let aql_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let mqd_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let eop_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ctrl_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let mes_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;

        for pa in [aql_ring_phys, mqd_phys, eop_phys, ctrl_phys, mes_ring_phys] {
            unsafe {
                core::ptr::write_bytes(hhdm.wrapping_add(pa.as_u64()) as *mut u8, 0, 4096);
            }
        }

        // Layout inside `ctrl_phys` (4 KiB):
        //   +0x00: u64 wptr
        //   +0x08: u64 rptr
        //   +0x10: u64 completion_fence (written by GPU EOP/completion signal)
        //   +0x18: u64 mes_api_status_fence (written by MES firmware on ADD_QUEUE completion)
        let wptr_phys = ctrl_phys.as_u64();
        let rptr_phys = ctrl_phys.as_u64() + 0x08;
        let fence_phys = ctrl_phys.as_u64() + 0x10;
        let api_status_phys = ctrl_phys.as_u64() + 0x18;
        let api_status_va = hhdm.wrapping_add(api_status_phys) as *const u64;
        let api_status_expected: u64 = 0x55AA_0001;

        // Initialize real architecture-appropriate Compute MQD in DMA RAM
        match self.arch_caps().lineage {
            AmdLineage::Rdna => {
                let mqd = V11ComputeMqd::init_aql_compute(
                    aql_ring_phys.as_u64(),
                    4096,
                    rptr_phys,
                    wptr_phys,
                    eop_phys.as_u64(),
                    0,
                    0,
                );
                unsafe {
                    core::ptr::write_volatile(
                        hhdm.wrapping_add(mqd_phys.as_u64()) as *mut V11ComputeMqd,
                        mqd,
                    );
                }
            }
            AmdLineage::Cdna => {
                let mqd = Gfx9ComputeMqd::init_aql_compute(
                    aql_ring_phys.as_u64(),
                    4096,
                    rptr_phys,
                    wptr_phys,
                    eop_phys.as_u64(),
                    0,
                    0,
                );
                unsafe {
                    core::ptr::write_volatile(
                        hhdm.wrapping_add(mqd_phys.as_u64()) as *mut Gfx9ComputeMqd,
                        mqd,
                    );
                }
            }
        }

        // Build 256-byte (64-dword) MES ADD_QUEUE packet and write to MES DMA ring
        let mes_pkt = MesAddQueuePacket::new_compute_aql(
            1,
            gpuvm_root_phys.as_u64(),
            0,
            mqd_phys.as_u64(),
            wptr_phys,
            0,
            api_status_phys,
            api_status_expected,
        );
        let mes_dwords = mes_pkt.to_dwords();
        let mes_ring_va = hhdm.wrapping_add(mes_ring_phys.as_u64()) as *mut u32;
        for (i, &dw) in mes_dwords.iter().enumerate() {
            unsafe { core::ptr::write_volatile(mes_ring_va.add(i), dw) };
        }
        fence(Ordering::Release);

        // Ring MES doorbell (or notify MES MMIO base if present) and poll MES_API_STATUS fence
        let mes_queue_added = if matches!(
            self.arch_caps().scheduler,
            QueueScheduler::MesV11 | QueueScheduler::MesV12
        ) {
            let mes_db_off = (MES_DOORBELL_SLOT as u64) * 8;
            if self.doorbell.base() != 0 && (mes_db_off as usize) + 8 <= self.doorbell_size {
                self.doorbell.write64_lo_hi(mes_db_off, 1);
            } else if let Some(mes_base) = self
                .ip_table
                .as_ref()
                .and_then(|t| t.mmio_base_bytes(HW_ID_MES, 0, 0))
            {
                self.mmio_write_checked(mes_base, 1);
            }
            let mut acked = false;
            for _ in 0..poll_limit {
                let cur = unsafe { core::ptr::read_volatile(api_status_va) };
                if cur == api_status_expected {
                    fence(Ordering::Acquire);
                    acked = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !acked {
                return Err(HalError::Exhausted);
            }
            true
        } else {
            false
        };

        self.mqd_phys = mqd_phys.as_u64();
        self.aql_ring_phys = aql_ring_phys.as_u64();
        self.aql_ring_va = hhdm.wrapping_add(aql_ring_phys.as_u64());
        self.aql_wptr = 0;
        self.wptr_va = hhdm.wrapping_add(wptr_phys);
        self.fence_phys = fence_phys;
        self.fence_va = hhdm.wrapping_add(fence_phys);
        self.mes_ring_phys = mes_ring_phys.as_u64();
        self.pipeline_ready = true;
        self.completed_fence = 0;

        Ok(HwPipelineReport {
            ip_count,
            psp_cmds_executed,
            ih_ring_phys,
            sdma_ring_phys,
            gpuvm_root_phys,
            mqd_phys,
            aql_ring_phys,
            fence_phys: PhysAddr::new(fence_phys),
            mes_ring_phys,
            mes_queue_added,
        })
    }

    /// Returns metadata from the most recent submitted packet:
    /// `(queue_id, cmd_iova, cmd_len, completed_fence)`.
    #[inline]
    pub const fn last_submission(&self) -> (u16, u64, u32, u64) {
        (
            self.last_queue_id,
            self.last_cmd_iova,
            self.last_cmd_len,
            self.completed_fence,
        )
    }
}

impl AccelHw for AmdGpuHw {
    fn hw_info(&self) -> AccelInfo {
        self.info
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        // Program 4-level GMC v11/v12 GPUVM page tables and issue a VMID0 TLB flush.
        self.gpuvm
            .map_4k_range(dev_iova, phys_base, len_bytes, writable, true)?;
        let regs = self.gpuvm.build_vm_context_regs(0);
        let needed_mmio = (MM_GCVM_INVALIDATE_ENG17_ACK_OFF + 4) as usize;
        if self.mmio.base() != 0 && self.mmio_size >= needed_mmio {
            self.mmio
                .write32(MM_GCVM_INVALIDATE_ENG17_REQ_OFF, regs.vm_invalidate_eng_req);
            for _ in 0..100_000u32 {
                if (self.mmio.read32(MM_GCVM_INVALIDATE_ENG17_ACK_OFF)
                    & regs.vm_invalidate_eng_ack_mask)
                    == regs.vm_invalidate_eng_ack_mask
                {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if queue_id >= self.info.max_queues || cmd_len == 0 {
            return Err(HalError::InvalidAlignment);
        }

        let db_off = (queue_id as u64) * 8;

        if self.pipeline_ready && self.aql_ring_va != 0 && self.fence_va != 0 {
            // Real bare-metal / DMA-backed submission path:
            // 1. Copy 64B AQL packet from GPUVM-mapped `cmd_iova` (or construct dispatch packet
            //    with real completion fence address) into the next hardware AQL ring slot.
            let mut pkt = if self.hhdm_offset != 0
                && (cmd_len as usize) >= size_of::<HsaAqlDispatchPacket>()
                && let Some(cmd_phys) = self.gpuvm.translate(cmd_iova)
            {
                let src_va = self.hhdm_offset.wrapping_add(cmd_phys.as_u64())
                    as *const HsaAqlDispatchPacket;
                unsafe { core::ptr::read_unaligned(src_va) }
            } else {
                HsaAqlDispatchPacket::new_dispatch(
                    1,
                    [64, 1, 1],
                    [64, 1, 1],
                    0,
                    0,
                    cmd_iova,
                    cmd_iova,
                    self.fence_phys,
                    true,
                )
            };
            if pkt.completion_signal == 0 {
                pkt.completion_signal = self.fence_phys;
            }

            let slot = (self.aql_wptr as usize) % AQL_RING_SLOTS;
            let dst = (self.aql_ring_va + (slot * size_of::<HsaAqlDispatchPacket>()) as u64)
                as *mut HsaAqlDispatchPacket;
            unsafe { core::ptr::write_volatile(dst, pkt) };

            let next_wptr = self.aql_wptr.wrapping_add(1);
            self.aql_wptr = next_wptr;
            if self.wptr_va != 0 {
                unsafe { core::ptr::write_volatile(self.wptr_va as *mut u64, next_wptr) };
            }
            fence(Ordering::Release);

            // 2. Ring 64-bit BAR2 WC doorbell with the new write pointer / signal fence!
            if self.doorbell.base() != 0 && (db_off as usize) + 8 <= self.doorbell_size {
                self.doorbell.write64_lo_hi(db_off, signal_fence);
            }

            // Do NOT fake `self.completed_fence = signal_fence`! `hw_poll_fence` reads real DMA memory.
            self.last_queue_id = queue_id;
            self.last_cmd_iova = cmd_iova;
            self.last_cmd_len = cmd_len;
            return Ok(());
        }

        // Legacy / unbound offline path (no DMA ring or completion fence bound).
        if self.doorbell.base() != 0 && (db_off as usize) + 8 <= self.doorbell_size {
            self.doorbell.write64_lo_hi(db_off, signal_fence);
        }
        self.last_queue_id = queue_id;
        self.last_cmd_iova = cmd_iova;
        self.last_cmd_len = cmd_len;
        self.completed_fence = signal_fence;
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        if self.pipeline_ready && self.fence_va != 0 {
            fence(Ordering::Acquire);
            let observed = unsafe { core::ptr::read_volatile(self.fence_va as *const u64) };
            if observed > self.completed_fence {
                self.completed_fence = observed;
            }
            return observed >= fence_val;
        }
        self.completed_fence >= fence_val
    }
}

pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<AmdGpuDevice<D>, HalError> {
    Ok(AccelEngine::new(AmdGpuHw::bind(ctx)?))
}
