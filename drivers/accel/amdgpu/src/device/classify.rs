use super::AmdGpuHw;
use crate::mes::{
    AMD_VENDOR_ID, AmdArchCaps, AmdGpuFamily, 
    
    
    
    PCI_CLASS_ACCELERATOR, PCI_CLASS_DISPLAY,
    
    
};
use drv_pci::PciDevice;
use kernel_driver_kit::accel_crtp::{AccelInfo, AccelKind};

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

}
