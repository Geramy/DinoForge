//! AMD GPU architectural capabilities, GPU family classification, MES/IH/SDMA ring
//! constants, and staged bare-metal pipeline configuration & report types.

use crate::firmware::AmdFwKind;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::PhysAddr;

pub const AMD_VENDOR_ID: u16 = 0x1002;
/// PCI Class 0x03 (Display/3D) for RDNA GPUs & APUs; Class 0x12 (Processing Accelerator) for headless CDNA MI100/200/300/350.
pub const PCI_CLASS_DISPLAY: u8 = 0x03;
pub const PCI_CLASS_ACCELERATOR: u8 = 0x12;
/// Standard GRBM_STATUS MMIO dword offset (`0x8010 * 4` on GFX9/GFX10/GFX11/GFX12).
pub const MM_GRBM_STATUS_OFF: u64 = 0x8010 * 4;
/// Default physical base assigned to the root GPUVM PDB2 when initialized from BAR0.
pub const DEFAULT_GPUVM_ROOT_OFFSET: u64 = 0x0010_0000;

/// Relative IH register offsets from `HW_ID_IH` segment 0 (or default BAR5 IH base `0x4280 * 4`).
pub const DEFAULT_IH_MMIO_BASE: u64 = 0x4280 * 4;
pub const IH_RB_CNTL_REL: u64 = 0x00;
pub const IH_RB_BASE_REL: u64 = 0x04;
pub const IH_RB_BASE_HI_REL: u64 = 0x08;
pub const IH_RB_RPTR_REL: u64 = 0x0C;
pub const IH_RB_WPTR_REL: u64 = 0x10;
pub const IH_RB_WPTR_ADDR_LO_REL: u64 = 0x14;
pub const IH_RB_WPTR_ADDR_HI_REL: u64 = 0x18;
pub const IH_DOORBELL_RPTR_REL: u64 = 0x1C;

/// Relative SDMA0 register offsets from `HW_ID_SDMA0` segment 0 (or default BAR5 SDMA0 base `0x4980 * 4`).
pub const DEFAULT_SDMA0_MMIO_BASE: u64 = 0x4A00 * 4;
pub const SDMA_QUEUE0_RB_CNTL_REL: u64 = 0x00;
pub const SDMA_QUEUE0_RB_BASE_REL: u64 = 0x04;
pub const SDMA_QUEUE0_RB_BASE_HI_REL: u64 = 0x08;
pub const SDMA_QUEUE0_RB_RPTR_ADDR_LO_REL: u64 = 0x0C;
pub const SDMA_QUEUE0_RB_RPTR_ADDR_HI_REL: u64 = 0x10;
pub const SDMA_QUEUE0_DOORBELL_REL: u64 = 0x14;

/// Default MES scheduler doorbell index in BAR2 (slot 63 = byte offset 504).
pub const MES_DOORBELL_SLOT: u32 = 63;
/// Number of 64-byte HSA AQL packets fitting in a 4 KiB hardware AQL ring buffer.
pub const AQL_RING_SLOTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdLineage {
    Rdna,
    Cdna,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueScheduler {
    /// Legacy MEC / KFD HIQ/HQD scheduler (CDNA 1–4 & RDNA 1–2).
    LegacyMecKfd,
    /// Micro Engine Scheduler v11 (RDNA 3 / RDNA 3.5).
    MesV11,
    /// Micro Engine Scheduler v12 (RDNA 4).
    MesV12,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdmaVersion {
    V4, // CDNA 1–4 (SDMA 4.2 / 4.4)
    V5, // RDNA 1–2 (SDMA 5.0 / 5.2)
    V6, // RDNA 3 / 3.5 (SDMA 6.0 / 6.1)
    V7, // RDNA 4 (SDMA 7.0)
}

/// Architectural capability profile distinguishing every RDNA and CDNA generation cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmdArchCaps {
    pub lineage: AmdLineage,
    pub scheduler: QueueScheduler,
    pub sdma: SdmaVersion,
    pub wave_size: u8,
    pub has_mfma: bool,
    pub has_wmma: bool,
    pub has_display_dcn: bool,
    pub xcd_count: u8,
}

/// Complete AMD RDNA (1 / 2 / 3 / 3.5 / 4) and CDNA (1 / 2 / 3 / 4) GPU family classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdGpuFamily {
    // --- RDNA Consumer / Workstation / APU ---
    Rdna1Gfx1010,     // RX 5700 XT / Navi 10 / 14 (GC 10.1.x)
    Rdna2Gfx1030,     // RX 6900/6800/6700 XT / Rembrandt APU (GC 10.3.x)
    Rdna3Gfx1100,     // RX 7900 XTX / 7800 XT / Phoenix APU (GC 11.0.x)
    Rdna35Gfx1150,    // Ryzen AI 300 Strix Point APU (GC 11.5.0)
    StrixHaloGfx1151, // Ryzen AI Max+ 395 Strix Halo 40 CU unified LPDDR5X (GC 11.5.1)
    Rdna4Gfx1201,     // RX 9070 XT / Radeon AI PRO R9700 (GC 12.0.x)

    // --- CDNA Datacenter / Compute Accelerators ---
    Cdna1Gfx908, // Instinct MI100 (Arcturus, GC 9.4.1, HBM2, MFMA)
    Cdna2Gfx90a, // Instinct MI210 / MI250 / MI250X (Aldebaran, GC 9.4.2, dual-GCD, XGMI)
    Cdna3Gfx942, // Instinct MI300A (unified HBM3) / MI300X / MI325X (GC 9.4.3/9.4.4, 8-XCD)
    Cdna4Gfx950, // Instinct MI350X / MI355X (GC 9.5.0, 8-XCD, FP4/FP6/FP8 MFMA, HBM3e)

    GenericIpDiscovery,
}

impl AmdGpuFamily {
    pub const fn arch_caps(self) -> AmdArchCaps {
        match self {
            Self::Rdna1Gfx1010 => AmdArchCaps {
                lineage: AmdLineage::Rdna,
                scheduler: QueueScheduler::LegacyMecKfd,
                sdma: SdmaVersion::V5,
                wave_size: 32,
                has_mfma: false,
                has_wmma: false,
                has_display_dcn: true,
                xcd_count: 1,
            },
            Self::Rdna2Gfx1030 => AmdArchCaps {
                lineage: AmdLineage::Rdna,
                scheduler: QueueScheduler::LegacyMecKfd,
                sdma: SdmaVersion::V5,
                wave_size: 32,
                has_mfma: false,
                has_wmma: false,
                has_display_dcn: true,
                xcd_count: 1,
            },
            Self::Rdna3Gfx1100 | Self::Rdna35Gfx1150 | Self::StrixHaloGfx1151 => AmdArchCaps {
                lineage: AmdLineage::Rdna,
                scheduler: QueueScheduler::MesV11,
                sdma: SdmaVersion::V6,
                wave_size: 32,
                has_mfma: false,
                has_wmma: true,
                has_display_dcn: true,
                xcd_count: 1,
            },
            Self::Rdna4Gfx1201 | Self::GenericIpDiscovery => AmdArchCaps {
                lineage: AmdLineage::Rdna,
                scheduler: QueueScheduler::MesV12,
                sdma: SdmaVersion::V7,
                wave_size: 32,
                has_mfma: false,
                has_wmma: true,
                has_display_dcn: true,
                xcd_count: 1,
            },
            Self::Cdna1Gfx908 => AmdArchCaps {
                lineage: AmdLineage::Cdna,
                scheduler: QueueScheduler::LegacyMecKfd,
                sdma: SdmaVersion::V4,
                wave_size: 64,
                has_mfma: true,
                has_wmma: false,
                has_display_dcn: false,
                xcd_count: 1,
            },
            Self::Cdna2Gfx90a => AmdArchCaps {
                lineage: AmdLineage::Cdna,
                scheduler: QueueScheduler::LegacyMecKfd,
                sdma: SdmaVersion::V4,
                wave_size: 64,
                has_mfma: true,
                has_wmma: false,
                has_display_dcn: false,
                xcd_count: 2,
            },
            Self::Cdna3Gfx942 | Self::Cdna4Gfx950 => AmdArchCaps {
                lineage: AmdLineage::Cdna,
                scheduler: QueueScheduler::LegacyMecKfd,
                sdma: SdmaVersion::V4,
                wave_size: 64,
                has_mfma: true,
                has_wmma: false,
                has_display_dcn: false,
                xcd_count: 8,
            },
        }
    }
}

/// Configuration inputs for `AmdGpuHw::init_hardware_pipeline`.
pub struct HwPipelineConfig<'a> {
    /// Mapped BAR0 VRAM aperture for reading IP Discovery at `vram_size - 64 KiB` (optional if `discovery_blob` supplied).
    pub vram_mmio: Option<MmioRegion>,
    /// Explicit IP Discovery blob (used when `vram_mmio` is not mapped).
    pub discovery_blob: Option<&'a [u8]>,
    /// Kernel Higher-Half Direct Map offset (`virt = hhdm_offset + phys`).
    pub hhdm_offset: u64,
    /// 1 MiB-aligned physical base for the PSP Trusted Memory Region (TMR).
    pub tmr_phys: PhysAddr,
    /// Size of the PSP TMR in bytes.
    pub tmr_size: u32,
    /// Linux `amdgpu/*.bin` firmware blobs to verify (IEEE CRC32) and upload through PSP C2P.
    pub firmware_blobs: &'a [(AmdFwKind, &'a [u8])],
    /// Maximum MMIO/DMA polling iterations before timing out with `HalError::Exhausted`.
    pub poll_limit: u32,
}

/// Summary of physical DMA addresses and bringup stages completed by `init_hardware_pipeline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwPipelineReport {
    pub ip_count: usize,
    pub psp_cmds_executed: usize,
    pub ih_ring_phys: PhysAddr,
    pub sdma_ring_phys: PhysAddr,
    pub gpuvm_root_phys: PhysAddr,
    pub mqd_phys: PhysAddr,
    pub aql_ring_phys: PhysAddr,
    pub fence_phys: PhysAddr,
    pub mes_ring_phys: PhysAddr,
    pub mes_queue_added: bool,
}
