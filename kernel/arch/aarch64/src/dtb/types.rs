//! Flattened DeviceTree (FDT v17) constants and zero-allocation output types.

use runtime_abi::{FramebufferInfo, PixelFormat};

use super::devices::trim_trailing_nuls;
use super::parse::FdtHeader;

/// FDT big-endian magic number (`0xD00DFEED`).
pub const FDT_MAGIC: u32 = 0xD00D_FEED;
/// Minimum supported FDT format version.
pub const FDT_MIN_VERSION: u32 = 16;
/// Current FDT format version.
pub const FDT_VERSION: u32 = 17;
/// Size of the fixed FDT header in bytes.
pub const FDT_HEADER_SIZE: usize = 40;
/// Maximum reasonable DTB size (16 MiB) when reading from a raw physical pointer.
pub const FDT_MAX_TOTAL_SIZE: usize = 16 * 1024 * 1024;

/// FDT structure block tokens.
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
pub const FDT_END_NODE: u32 = 0x0000_0002;
pub const FDT_PROP: u32 = 0x0000_0003;
pub const FDT_NOP: u32 = 0x0000_0004;
pub const FDT_END: u32 = 0x0000_0009;

/// Maximum number of `/memory@*` regions extracted without heap allocation.
pub const MAX_MEMORY_REGIONS: usize = 16;
/// Maximum number of matched platform peripheral MMIO entries.
pub const MAX_PERIPHERAL_NODES: usize = 24;
/// Maximum `/chosen` `bootargs` length stored inline.
pub const MAX_BOOTARGS_LEN: usize = 512;

/// Physical memory range discovered from `/memory@*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtbMemoryRegion {
    pub base: u64,
    pub size: u64,
}

/// Physical MMIO base + size discovered for a platform peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    pub base: u64,
    pub size: u64,
}

/// Parsed `/chosen` boot configuration (command line + initrd/ramdisk range).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChosenInfo {
    bootargs_buf: [u8; MAX_BOOTARGS_LEN],
    bootargs_len: usize,
    pub initrd_start: Option<u64>,
    pub initrd_end: Option<u64>,
}

impl ChosenInfo {
    pub const fn empty() -> Self {
        Self {
            bootargs_buf: [0u8; MAX_BOOTARGS_LEN],
            bootargs_len: 0,
            initrd_start: None,
            initrd_end: None,
        }
    }

    pub fn bootargs(&self) -> &str {
        core::str::from_utf8(&self.bootargs_buf[..self.bootargs_len]).unwrap_or("")
    }

    pub fn initrd_size(&self) -> Option<u64> {
        let start = self.initrd_start?;
        let end = self.initrd_end?;
        end.checked_sub(start)
    }

    pub(super) fn set_bootargs(&mut self, raw: &[u8]) {
        let trimmed = trim_trailing_nuls(raw);
        let n = trimmed.len().min(MAX_BOOTARGS_LEN);
        self.bootargs_buf[..n].copy_from_slice(&trimmed[..n]);
        self.bootargs_len = n;
    }
}

/// Parsed `simple-framebuffer` display descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleFramebuffer {
    pub phys_base: u64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub stride_pixels: u32,
    pub format: PixelFormat,
}

impl SimpleFramebuffer {
    /// Converts this FDT `simple-framebuffer` descriptor into a kernel `FramebufferInfo`.
    pub const fn to_framebuffer_info(&self, virt_base: u64) -> FramebufferInfo {
        FramebufferInfo {
            phys_base: self.phys_base,
            virt_base,
            size_bytes: self.size_bytes,
            width: self.width,
            height: self.height,
            stride_pixels: self.stride_pixels,
            pixel_format: self.format,
        }
    }
}

/// Recognized Qualcomm / Android phone platform peripheral classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeripheralKind {
    Kgsl3d0,
    Ipa,
    Wcn6450,
    Qupv3,
    Ufshc,
    MdssMdp,
    Goodix,
}

/// Matched peripheral entry from the DeviceTree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeripheralNode {
    pub kind: PeripheralKind,
    pub mmio: MmioRegion,
}

/// Extracted platform peripheral MMIO map (Qualcomm SM7635 / Motorola Edge 70 Fusion & generic SoCs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformPeripherals {
    pub kgsl_3d0: Option<MmioRegion>,
    pub ipa: Option<MmioRegion>,
    pub wcn6450: Option<MmioRegion>,
    pub qupv3: Option<MmioRegion>,
    pub ufshc: Option<MmioRegion>,
    pub mdss_mdp: Option<MmioRegion>,
    pub goodix: Option<MmioRegion>,
    entries: [Option<PeripheralNode>; MAX_PERIPHERAL_NODES],
    entry_count: usize,
}

impl PlatformPeripherals {
    pub const fn empty() -> Self {
        Self {
            kgsl_3d0: None,
            ipa: None,
            wcn6450: None,
            qupv3: None,
            ufshc: None,
            mdss_mdp: None,
            goodix: None,
            entries: [None; MAX_PERIPHERAL_NODES],
            entry_count: 0,
        }
    }

    pub fn count(&self) -> usize {
        self.entry_count
    }

    pub fn entry(&self, idx: usize) -> Option<PeripheralNode> {
        if idx < self.entry_count {
            self.entries[idx]
        } else {
            None
        }
    }

    pub(super) fn record(&mut self, kind: PeripheralKind, mmio: MmioRegion) {
        match kind {
            PeripheralKind::Kgsl3d0 => {
                if self.kgsl_3d0.is_none() {
                    self.kgsl_3d0 = Some(mmio);
                }
            }
            PeripheralKind::Ipa => {
                if self.ipa.is_none() {
                    self.ipa = Some(mmio);
                }
            }
            PeripheralKind::Wcn6450 => {
                if self.wcn6450.is_none() {
                    self.wcn6450 = Some(mmio);
                }
            }
            PeripheralKind::Qupv3 => {
                if self.qupv3.is_none() {
                    self.qupv3 = Some(mmio);
                }
            }
            PeripheralKind::Ufshc => {
                if self.ufshc.is_none() {
                    self.ufshc = Some(mmio);
                }
            }
            PeripheralKind::MdssMdp => {
                if self.mdss_mdp.is_none() {
                    self.mdss_mdp = Some(mmio);
                }
            }
            PeripheralKind::Goodix => {
                if self.goodix.is_none() {
                    self.goodix = Some(mmio);
                }
            }
        }
        if self.entry_count < MAX_PERIPHERAL_NODES {
            self.entries[self.entry_count] = Some(PeripheralNode { kind, mmio });
            self.entry_count += 1;
        }
    }
}

/// Complete zero-allocation result of parsing a Flattened DeviceTree blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedDeviceTree {
    pub header: FdtHeader,
    pub(super) memory_regions: [DtbMemoryRegion; MAX_MEMORY_REGIONS],
    pub(super) memory_region_count: usize,
    pub chosen: ChosenInfo,
    pub framebuffer: Option<SimpleFramebuffer>,
    pub peripherals: PlatformPeripherals,
}

impl ParsedDeviceTree {
    pub fn memory_regions(&self) -> &[DtbMemoryRegion] {
        &self.memory_regions[..self.memory_region_count]
    }

    pub fn total_memory_bytes(&self) -> u64 {
        let mut total = 0u64;
        for r in self.memory_regions() {
            total = total.saturating_add(r.size);
        }
        total
    }

    pub fn primary_memory(&self) -> Option<DtbMemoryRegion> {
        self.memory_regions().first().copied()
    }

    pub(super) fn push_memory(&mut self, region: DtbMemoryRegion) {
        if region.size > 0 && self.memory_region_count < MAX_MEMORY_REGIONS {
            self.memory_regions[self.memory_region_count] = region;
            self.memory_region_count += 1;
        }
    }
}
