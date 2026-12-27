//! Zero-allocation Flattened DeviceTree (FDT v17 / `0xD00DFEED`) parser and
//! ARM64 Linux `Image` (`ARMd`) boot handoff support for AArch64 targets.
//!
//! Designed for `#![no_std]` early boot on Qualcomm/Android ARM64 hardware
//! (e.g. Motorola Edge 70 Fusion / SM7635 via `fastboot boot`) where the
//! bootloader jumps to our kernel with `x0 = dtb_phys`.

use kernel_hal::HalError;
use runtime_abi::{FramebufferInfo, PixelFormat};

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

/// ARM64 Linux `Image` header magic (`"ARM\x64"` / `"ARMd"` in little-endian).
pub const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241;
/// Size of the standard ARM64 Linux `Image` boot header in bytes.
pub const ARM64_IMAGE_HEADER_SIZE: usize = 64;
/// Standard AArch64 `b #0x40` instruction skipping the 64-byte header into `_start`.
pub const ARM64_BRANCH_OVER_HEADER: u32 = 0x1400_0010;
/// Default ARM64 kernel load offset from 2 MiB-aligned RAM base (512 KiB).
pub const ARM64_DEFAULT_TEXT_OFFSET: u64 = 0x0008_0000;
/// ARM64 `flags` bit 0 = 0 (little-endian kernel).
pub const ARM64_FLAG_LITTLE_ENDIAN: u64 = 0;
/// ARM64 `flags` bits 2..1 = 0b01 (4 KiB base pages).
pub const ARM64_FLAG_PAGE_SIZE_4K: u64 = 1 << 1;
/// ARM64 `flags` bit 3 = 1 (kernel may be placed anywhere in physical RAM).
pub const ARM64_FLAG_PHYS_PLACEMENT_ANY: u64 = 1 << 3;
/// Standard Qualcomm/Android ABL flags (`0x0A`: little-endian, 4 KiB pages, flexible placement).
pub const ARM64_DEFAULT_FLAGS: u64 =
    ARM64_FLAG_LITTLE_ENDIAN | ARM64_FLAG_PAGE_SIZE_4K | ARM64_FLAG_PHYS_PLACEMENT_ANY;

/// Maximum number of `/memory@*` regions extracted without heap allocation.
pub const MAX_MEMORY_REGIONS: usize = 16;
/// Maximum number of matched platform peripheral MMIO entries.
pub const MAX_PERIPHERAL_NODES: usize = 24;
/// Maximum `/chosen` `bootargs` length stored inline.
pub const MAX_BOOTARGS_LEN: usize = 512;
/// Maximum DeviceTree nesting depth tracked during parsing.
const MAX_NODE_DEPTH: usize = 16;

/// Standard 64-byte ARM64 Linux `Image` header required by Qualcomm ABL (`fastboot boot`),
/// U-Boot `booti`, and Linux-protocol ARM64 bootloaders.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64LinuxImageHeader {
    /// Executable branch instruction (`b #0x40` -> jumps past this 64-byte header).
    pub code0: u32,
    /// Secondary instruction word (typically `0` or `nop`).
    pub code1: u32,
    /// Kernel load offset from RAM base (little-endian).
    pub text_offset: u64,
    /// Effective size of kernel image in memory (little-endian).
    pub image_size: u64,
    /// Kernel flags: bit 0 endianness (0=LE), bits 2..1 page size (1=4K), bit 3 placement (1=any).
    pub flags: u64,
    pub res2: u64,
    pub res3: u64,
    pub res4: u64,
    /// Magic number `0x644D5241` (`"ARMd"`).
    pub magic: u32,
    /// Reserved (or PE/COFF offset when booting as EFI stub).
    pub res5: u32,
}

const _: () = assert!(core::mem::size_of::<Arm64LinuxImageHeader>() == ARM64_IMAGE_HEADER_SIZE);

impl Arm64LinuxImageHeader {
    /// Constructs a standard 4 KiB-page, little-endian ARM64 `Image` header (`flags = 0x0A`).
    pub const fn new(text_offset: u64, image_size: u64) -> Self {
        Self::with_flags(text_offset, image_size, ARM64_DEFAULT_FLAGS)
    }

    /// Constructs an ARM64 `Image` header with explicit `flags`.
    pub const fn with_flags(text_offset: u64, image_size: u64, flags: u64) -> Self {
        Self {
            code0: ARM64_BRANCH_OVER_HEADER,
            code1: 0,
            text_offset,
            image_size,
            flags,
            res2: 0,
            res3: 0,
            res4: 0,
            magic: ARM64_IMAGE_MAGIC,
            res5: 0,
        }
    }

    /// Constructs an ARM64 `Image` header branching to an arbitrary 4-byte-aligned entry offset.
    pub const fn with_branch_offset(
        entry_offset_bytes: u32,
        text_offset: u64,
        image_size: u64,
    ) -> Self {
        let imm26 = (entry_offset_bytes >> 2) & 0x03FF_FFFF;
        let code0 = 0x1400_0000 | imm26;
        Self {
            code0,
            code1: 0,
            text_offset,
            image_size,
            flags: ARM64_DEFAULT_FLAGS,
            res2: 0,
            res3: 0,
            res4: 0,
            magic: ARM64_IMAGE_MAGIC,
            res5: 0,
        }
    }

    /// Serializes this header into its exact 64-byte little-endian binary wire format.
    pub fn to_bytes(&self) -> [u8; ARM64_IMAGE_HEADER_SIZE] {
        let mut out = [0u8; ARM64_IMAGE_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.code0.to_le_bytes());
        out[4..8].copy_from_slice(&self.code1.to_le_bytes());
        out[8..16].copy_from_slice(&self.text_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.image_size.to_le_bytes());
        out[24..32].copy_from_slice(&self.flags.to_le_bytes());
        out[32..40].copy_from_slice(&self.res2.to_le_bytes());
        out[40..48].copy_from_slice(&self.res3.to_le_bytes());
        out[48..56].copy_from_slice(&self.res4.to_le_bytes());
        out[56..60].copy_from_slice(&self.magic.to_le_bytes());
        out[60..64].copy_from_slice(&self.res5.to_le_bytes());
        out
    }

    /// Parses and validates a 64-byte ARM64 Linux `Image` header from `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, HalError> {
        if bytes.len() < ARM64_IMAGE_HEADER_SIZE {
            return Err(HalError::InvalidAlignment);
        }
        let hdr = Self {
            code0: read_le_u32(bytes, 0),
            code1: read_le_u32(bytes, 4),
            text_offset: read_le_u64(bytes, 8),
            image_size: read_le_u64(bytes, 16),
            flags: read_le_u64(bytes, 24),
            res2: read_le_u64(bytes, 32),
            res3: read_le_u64(bytes, 40),
            res4: read_le_u64(bytes, 48),
            magic: read_le_u32(bytes, 56),
            res5: read_le_u32(bytes, 60),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validates the ARM64 magic (`"ARMd"`) and endianness/page flags.
    pub fn validate(&self) -> Result<(), HalError> {
        if self.magic != ARM64_IMAGE_MAGIC {
            return Err(HalError::Unsupported);
        }
        if !self.is_little_endian() {
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    /// Returns `true` when bit 0 of `flags` indicates little-endian execution.
    pub const fn is_little_endian(&self) -> bool {
        (self.flags & 0x1) == 0
    }

    /// Returns `true` when bits 2..1 of `flags` specify 4 KiB base pages (`0b01`).
    pub const fn is_4k_pages(&self) -> bool {
        ((self.flags >> 1) & 0x3) == 1
    }

    /// Returns `true` when bit 3 of `flags` allows physical placement anywhere in RAM.
    pub const fn allows_any_ram_placement(&self) -> bool {
        (self.flags & ARM64_FLAG_PHYS_PLACEMENT_ANY) != 0
    }
}

/// Parsed 40-byte Flattened DeviceTree binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtHeader {
    pub magic: u32,
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

impl FdtHeader {
    /// Parses and validates an FDT header against the full `dtb_bytes` buffer.
    pub fn parse(dtb_bytes: &[u8]) -> Result<Self, HalError> {
        if dtb_bytes.len() < FDT_HEADER_SIZE {
            return Err(HalError::InvalidAlignment);
        }
        let magic = read_be_u32(dtb_bytes, 0);
        if magic != FDT_MAGIC {
            return Err(HalError::Unsupported);
        }
        let totalsize = read_be_u32(dtb_bytes, 4);
        let off_dt_struct = read_be_u32(dtb_bytes, 8);
        let off_dt_strings = read_be_u32(dtb_bytes, 12);
        let off_mem_rsvmap = read_be_u32(dtb_bytes, 16);
        let version = read_be_u32(dtb_bytes, 20);
        let last_comp_version = read_be_u32(dtb_bytes, 24);
        let boot_cpuid_phys = read_be_u32(dtb_bytes, 28);
        let size_dt_strings = read_be_u32(dtb_bytes, 32);
        let size_dt_struct = read_be_u32(dtb_bytes, 36);

        if (totalsize as usize) < FDT_HEADER_SIZE || (totalsize as usize) > dtb_bytes.len() {
            return Err(HalError::InvalidAlignment);
        }
        if version < FDT_MIN_VERSION || last_comp_version > FDT_VERSION {
            return Err(HalError::Unsupported);
        }
        if (off_dt_struct & 3) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let struct_end = (off_dt_struct as usize)
            .checked_add(size_dt_struct as usize)
            .ok_or(HalError::InvalidAlignment)?;
        let strings_end = (off_dt_strings as usize)
            .checked_add(size_dt_strings as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if struct_end > totalsize as usize || strings_end > totalsize as usize {
            return Err(HalError::InvalidAlignment);
        }
        if (off_mem_rsvmap as usize) > totalsize as usize {
            return Err(HalError::InvalidAlignment);
        }

        Ok(Self {
            magic,
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            version,
            last_comp_version,
            boot_cpuid_phys,
            size_dt_strings,
            size_dt_struct,
        })
    }
}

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

    fn set_bootargs(&mut self, raw: &[u8]) {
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

    fn record(&mut self, kind: PeripheralKind, mmio: MmioRegion) {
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
    memory_regions: [DtbMemoryRegion; MAX_MEMORY_REGIONS],
    memory_region_count: usize,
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

    fn push_memory(&mut self, region: DtbMemoryRegion) {
        if region.size > 0 && self.memory_region_count < MAX_MEMORY_REGIONS {
            self.memory_regions[self.memory_region_count] = region;
            self.memory_region_count += 1;
        }
    }
}

/// Per-node transient state stored on the fixed-depth parser stack.
#[derive(Clone, Copy)]
struct NodeFrame<'a> {
    name: &'a str,
    /// `#address-cells` for direct children of this node.
    child_addr_cells: u32,
    /// `#size-cells` for direct children of this node.
    child_size_cells: u32,
    /// Parent's `#address-cells` governing this node's `reg` property.
    my_addr_cells: u32,
    /// Parent's `#size-cells` governing this node's `reg` property.
    my_size_cells: u32,
    compatible: &'a [u8],
    device_type: &'a [u8],
    reg: &'a [u8],
    fb_width: Option<u32>,
    fb_height: Option<u32>,
    fb_stride: Option<u32>,
    fb_format: &'a [u8],
    committed: bool,
}

impl<'a> NodeFrame<'a> {
    const fn empty() -> Self {
        Self {
            name: "",
            child_addr_cells: 2,
            child_size_cells: 1,
            my_addr_cells: 2,
            my_size_cells: 1,
            compatible: &[],
            device_type: &[],
            reg: &[],
            fb_width: None,
            fb_height: None,
            fb_stride: None,
            fb_format: &[],
            committed: false,
        }
    }
}

/// Parses a Flattened DeviceTree (FDT v17) binary blob with zero heap allocations.
pub fn parse_fdt(dtb_bytes: &[u8]) -> Result<ParsedDeviceTree, HalError> {
    let header = FdtHeader::parse(dtb_bytes)?;
    let struct_start = header.off_dt_struct as usize;
    let struct_end = struct_start + header.size_dt_struct as usize;
    let strings_start = header.off_dt_strings as usize;
    let strings_end = strings_start + header.size_dt_strings as usize;

    let struct_block = &dtb_bytes[struct_start..struct_end];
    let strings_block = &dtb_bytes[strings_start..strings_end];

    let mut parsed = ParsedDeviceTree {
        header,
        memory_regions: [DtbMemoryRegion { base: 0, size: 0 }; MAX_MEMORY_REGIONS],
        memory_region_count: 0,
        chosen: ChosenInfo::empty(),
        framebuffer: None,
        peripherals: PlatformPeripherals::empty(),
    };

    let mut stack = [NodeFrame::empty(); MAX_NODE_DEPTH];
    let mut depth: usize = 0;
    let mut off: usize = 0;
    let mut saw_end = false;

    while off + 4 <= struct_block.len() {
        let token = read_be_u32(struct_block, off);
        off += 4;

        match token {
            FDT_BEGIN_NODE => {
                // Commit parent properties before entering a child node (FDT requires all
                // properties of a node to appear before its subnodes).
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    commit_node(&mut stack[depth - 1], depth - 1, &mut parsed);
                }

                let name_bytes = read_cstr_bytes(struct_block, off)?;
                let name_len_with_nul = name_bytes.len() + 1;
                off = align_up_4(off + name_len_with_nul);
                if off > struct_block.len() {
                    return Err(HalError::InvalidAlignment);
                }

                let name = core::str::from_utf8(name_bytes).unwrap_or("");
                let (my_addr_cells, my_size_cells) = if depth == 0 {
                    (2, 1)
                } else {
                    let parent = &stack[(depth - 1).min(MAX_NODE_DEPTH - 1)];
                    (parent.child_addr_cells, parent.child_size_cells)
                };

                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame {
                        name,
                        child_addr_cells: 2,
                        child_size_cells: 1,
                        my_addr_cells,
                        my_size_cells,
                        compatible: &[],
                        device_type: &[],
                        reg: &[],
                        fb_width: None,
                        fb_height: None,
                        fb_stride: None,
                        fb_format: &[],
                        committed: false,
                    };
                }
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(HalError::InvalidAlignment);
                }
                depth -= 1;
                if depth < MAX_NODE_DEPTH {
                    commit_node(&mut stack[depth], depth, &mut parsed);
                }
            }
            FDT_PROP => {
                if off + 8 > struct_block.len() {
                    return Err(HalError::InvalidAlignment);
                }
                let prop_len = read_be_u32(struct_block, off) as usize;
                let nameoff = read_be_u32(struct_block, off + 4) as usize;
                off += 8;

                let val_end = off.checked_add(prop_len).ok_or(HalError::InvalidAlignment)?;
                if val_end > struct_block.len() {
                    return Err(HalError::InvalidAlignment);
                }
                let prop_val = &struct_block[off..val_end];
                off = align_up_4(val_end);
                if off > struct_block.len() {
                    return Err(HalError::InvalidAlignment);
                }

                let prop_name_bytes = read_cstr_bytes(strings_block, nameoff)?;
                let prop_name = core::str::from_utf8(prop_name_bytes).unwrap_or("");

                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    let node = &mut stack[depth - 1];
                    match prop_name {
                        "#address-cells" => {
                            if let Some(v) = parse_be_u32(prop_val) {
                                node.child_addr_cells = v;
                            }
                        }
                        "#size-cells" => {
                            if let Some(v) = parse_be_u32(prop_val) {
                                node.child_size_cells = v;
                            }
                        }
                        "compatible" => node.compatible = prop_val,
                        "device_type" => node.device_type = prop_val,
                        "reg" => node.reg = prop_val,
                        "width" => node.fb_width = parse_be_u32(prop_val),
                        "height" => node.fb_height = parse_be_u32(prop_val),
                        "stride" => node.fb_stride = parse_be_u32(prop_val),
                        "format" => node.fb_format = prop_val,
                        "bootargs" if depth == 2 && node.name == "chosen" => {
                            parsed.chosen.set_bootargs(prop_val);
                        }
                        "linux,initrd-start" if depth == 2 && node.name == "chosen" => {
                            parsed.chosen.initrd_start = parse_be_u32_or_u64(prop_val);
                        }
                        "linux,initrd-end" if depth == 2 && node.name == "chosen" => {
                            parsed.chosen.initrd_end = parse_be_u32_or_u64(prop_val);
                        }
                        _ => {}
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => {
                saw_end = true;
                break;
            }
            _ => return Err(HalError::InvalidAlignment),
        }
    }

    if !saw_end || depth != 0 {
        return Err(HalError::InvalidAlignment);
    }

    Ok(parsed)
}

/// Parses a Flattened DeviceTree starting at a raw physical/virtual pointer (`x0 = dtb_phys`
/// handed off by Qualcomm ABL or U-Boot).
///
/// # Safety
/// `dtb_ptr` must be non-null and point to a valid mapped FDT header and `totalsize` bytes of
/// readable memory.
pub unsafe fn parse_fdt_from_ptr(dtb_ptr: *const u8) -> Result<ParsedDeviceTree, HalError> {
    if dtb_ptr.is_null() {
        return Err(HalError::NotMapped);
    }
    let header_slice = unsafe { core::slice::from_raw_parts(dtb_ptr, FDT_HEADER_SIZE) };
    let magic = read_be_u32(header_slice, 0);
    if magic != FDT_MAGIC {
        return Err(HalError::Unsupported);
    }
    let totalsize = read_be_u32(header_slice, 4) as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > FDT_MAX_TOTAL_SIZE {
        return Err(HalError::InvalidAlignment);
    }
    let full_slice = unsafe { core::slice::from_raw_parts(dtb_ptr, totalsize) };
    parse_fdt(full_slice)
}

fn commit_node(node: &mut NodeFrame<'_>, node_depth: usize, out: &mut ParsedDeviceTree) {
    if node.committed {
        return;
    }
    node.committed = true;

    // 1. `/memory@*` (top-level child of root, or any node with `device_type = "memory"`)
    let is_memory_name = node_depth == 1
        && (node.name == "memory" || node.name.starts_with("memory@"));
    let is_memory_type = trim_trailing_nuls(node.device_type) == b"memory";
    if (is_memory_name || is_memory_type) && !node.reg.is_empty() {
        parse_reg_pairs(
            node.reg,
            node.my_addr_cells,
            node.my_size_cells,
            |base, size| out.push_memory(DtbMemoryRegion { base, size }),
        );
    }

    // 2. `simple-framebuffer`
    if compatible_has_exact(node.compatible, "simple-framebuffer") {
        let mut fb_reg: Option<(u64, u64)> = None;
        parse_reg_pairs(
            node.reg,
            node.my_addr_cells,
            node.my_size_cells,
            |base, size| {
                if fb_reg.is_none() {
                    fb_reg = Some((base, size));
                }
            },
        );
        if let (Some((phys_base, size_bytes)), Some(width), Some(height)) =
            (fb_reg, node.fb_width, node.fb_height)
        {
            let format = parse_simplefb_format(node.fb_format);
            let bpp = match format {
                PixelFormat::Bitmask => {
                    let fmt_str = core::str::from_utf8(trim_trailing_nuls(node.fb_format))
                        .unwrap_or("");
                    if fmt_str.eq_ignore_ascii_case("r5g6b5") {
                        2u32
                    } else {
                        4u32
                    }
                }
                PixelFormat::Rgb888 | PixelFormat::Bgr888 => 4u32,
            };
            let stride_bytes = node.fb_stride.unwrap_or(width.saturating_mul(bpp));
            let stride_pixels = if bpp > 0 {
                stride_bytes / bpp
            } else {
                width
            };
            out.framebuffer = Some(SimpleFramebuffer {
                phys_base,
                size_bytes,
                width,
                height,
                stride_bytes,
                stride_pixels,
                format,
            });
        }
    }

    // 3. Platform peripheral MMIO bases (Qualcomm Snapdragon / Motorola Edge 70 Fusion & friends)
    if let Some(kind) = match_peripheral_kind(node.compatible) {
        let mut first_reg: Option<MmioRegion> = None;
        parse_reg_pairs(
            node.reg,
            node.my_addr_cells,
            node.my_size_cells,
            |base, size| {
                if first_reg.is_none() {
                    first_reg = Some(MmioRegion { base, size });
                }
            },
        );
        if let Some(mmio) = first_reg {
            out.peripherals.record(kind, mmio);
        }
    }
}

fn match_peripheral_kind(compatible: &[u8]) -> Option<PeripheralKind> {
    if compatible.is_empty() {
        return None;
    }
    for entry_bytes in compatible.split(|&b| b == 0) {
        if entry_bytes.is_empty() {
            continue;
        }
        let Ok(entry) = core::str::from_utf8(entry_bytes) else {
            continue;
        };
        if entry.contains("qcom,kgsl-3d0") || entry.contains("kgsl-3d0") {
            return Some(PeripheralKind::Kgsl3d0);
        }
        if entry.contains("qcom,ipa") {
            return Some(PeripheralKind::Ipa);
        }
        if entry.contains("qcom,wcn6450") {
            return Some(PeripheralKind::Wcn6450);
        }
        if entry.contains("qcom,qupv3") || entry.contains("qcom,geni-se-qup") {
            return Some(PeripheralKind::Qupv3);
        }
        if entry.contains("qcom,ufshc") {
            return Some(PeripheralKind::Ufshc);
        }
        if entry.contains("qcom,mdss_mdp")
            || entry.contains("qcom,mdss-mdp")
            || entry.contains("qcom,sm7635-dpu")
        {
            return Some(PeripheralKind::MdssMdp);
        }
        if entry.contains("goodix") {
            return Some(PeripheralKind::Goodix);
        }
    }
    None
}

fn compatible_has_exact(compatible: &[u8], target: &str) -> bool {
    compatible
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .any(|s| s == target.as_bytes())
}

fn parse_simplefb_format(raw: &[u8]) -> PixelFormat {
    let trimmed = trim_trailing_nuls(raw);
    let Ok(s) = core::str::from_utf8(trimmed) else {
        return PixelFormat::Bgr888;
    };
    if s.eq_ignore_ascii_case("a8r8g8b8")
        || s.eq_ignore_ascii_case("x8r8g8b8")
        || s.eq_ignore_ascii_case("b8g8r8a8")
        || s.eq_ignore_ascii_case("b8g8r8x8")
    {
        PixelFormat::Bgr888
    } else if s.eq_ignore_ascii_case("a8b8g8r8")
        || s.eq_ignore_ascii_case("x8b8g8r8")
        || s.eq_ignore_ascii_case("r8g8b8a8")
        || s.eq_ignore_ascii_case("r8g8b8x8")
    {
        PixelFormat::Rgb888
    } else if s.eq_ignore_ascii_case("r5g6b5")
        || s.eq_ignore_ascii_case("a2r10g10b10")
        || s.eq_ignore_ascii_case("x2r10g10b10")
    {
        PixelFormat::Bitmask
    } else {
        PixelFormat::Bgr888
    }
}

fn parse_reg_pairs<F: FnMut(u64, u64)>(
    reg: &[u8],
    addr_cells: u32,
    size_cells: u32,
    mut on_pair: F,
) {
    if addr_cells == 0 || addr_cells > 2 || size_cells > 2 {
        return;
    }
    let addr_bytes = (addr_cells as usize) * 4;
    let size_bytes = (size_cells as usize) * 4;
    let stride = addr_bytes + size_bytes;
    if stride == 0 {
        return;
    }
    let mut off = 0usize;
    while off + stride <= reg.len() {
        let base = read_be_cells(&reg[off..off + addr_bytes], addr_cells);
        let size = if size_cells == 0 {
            0
        } else {
            read_be_cells(&reg[off + addr_bytes..off + stride], size_cells)
        };
        on_pair(base, size);
        off += stride;
    }
}

fn read_be_cells(bytes: &[u8], cells: u32) -> u64 {
    match cells {
        1 if bytes.len() >= 4 => read_be_u32(bytes, 0) as u64,
        2 if bytes.len() >= 8 => {
            ((read_be_u32(bytes, 0) as u64) << 32) | (read_be_u32(bytes, 4) as u64)
        }
        _ => 0,
    }
}

fn parse_be_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() >= 4 {
        Some(read_be_u32(bytes, 0))
    } else {
        None
    }
}

fn parse_be_u32_or_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.len() >= 8 {
        Some(((read_be_u32(bytes, 0) as u64) << 32) | (read_be_u32(bytes, 4) as u64))
    } else if bytes.len() >= 4 {
        Some(read_be_u32(bytes, 0) as u64)
    } else {
        None
    }
}

fn read_cstr_bytes(buf: &[u8], start: usize) -> Result<&[u8], HalError> {
    if start >= buf.len() {
        return Err(HalError::InvalidAlignment);
    }
    let mut end = start;
    while end < buf.len() {
        if buf[end] == 0 {
            return Ok(&buf[start..end]);
        }
        end += 1;
    }
    Err(HalError::InvalidAlignment)
}

fn trim_trailing_nuls(mut s: &[u8]) -> &[u8] {
    while let Some(&0) = s.last() {
        s = &s[..s.len() - 1];
    }
    s
}

#[inline]
const fn align_up_4(v: usize) -> usize {
    (v + 3) & !3
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Zero-alloc fixed-buffer FDT v17 builder used to construct realistic synthetic DTBs in tests.
    struct SyntheticFdtBuilder {
        struct_buf: [u8; 4096],
        struct_len: usize,
        strings_buf: [u8; 1024],
        strings_len: usize,
    }

    impl SyntheticFdtBuilder {
        const fn new() -> Self {
            Self {
                struct_buf: [0u8; 4096],
                struct_len: 0,
                strings_buf: [0u8; 1024],
                strings_len: 0,
            }
        }

        fn push_u32(&mut self, v: u32) {
            self.struct_buf[self.struct_len..self.struct_len + 4]
                .copy_from_slice(&v.to_be_bytes());
            self.struct_len += 4;
        }

        fn push_bytes_padded(&mut self, bytes: &[u8]) {
            self.struct_buf[self.struct_len..self.struct_len + bytes.len()].copy_from_slice(bytes);
            self.struct_len += bytes.len();
            while (self.struct_len & 3) != 0 {
                self.struct_buf[self.struct_len] = 0;
                self.struct_len += 1;
            }
        }

        fn intern_string(&mut self, name: &str) -> u32 {
            let off = self.strings_len as u32;
            let bytes = name.as_bytes();
            self.strings_buf[self.strings_len..self.strings_len + bytes.len()]
                .copy_from_slice(bytes);
            self.strings_len += bytes.len();
            self.strings_buf[self.strings_len] = 0;
            self.strings_len += 1;
            off
        }

        fn begin_node(&mut self, name: &str) {
            self.push_u32(FDT_BEGIN_NODE);
            let mut tmp = [0u8; 128];
            let b = name.as_bytes();
            tmp[..b.len()].copy_from_slice(b);
            tmp[b.len()] = 0;
            self.push_bytes_padded(&tmp[..b.len() + 1]);
        }

        fn end_node(&mut self) {
            self.push_u32(FDT_END_NODE);
        }

        fn prop(&mut self, name: &str, value: &[u8]) {
            let nameoff = self.intern_string(name);
            self.push_u32(FDT_PROP);
            self.push_u32(value.len() as u32);
            self.push_u32(nameoff);
            self.push_bytes_padded(value);
        }

        fn prop_u32(&mut self, name: &str, val: u32) {
            self.prop(name, &val.to_be_bytes());
        }

        fn prop_u64(&mut self, name: &str, val: u64) {
            self.prop(name, &val.to_be_bytes());
        }

        fn prop_str(&mut self, name: &str, val: &str) {
            let mut tmp = [0u8; 256];
            let b = val.as_bytes();
            tmp[..b.len()].copy_from_slice(b);
            tmp[b.len()] = 0;
            self.prop(name, &tmp[..b.len() + 1]);
        }

        fn prop_reg64(&mut self, base: u64, size: u64) {
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&base.to_be_bytes());
            buf[8..16].copy_from_slice(&size.to_be_bytes());
            self.prop("reg", &buf);
        }

        fn finish(&mut self, out: &mut [u8; 8192]) -> usize {
            self.push_u32(FDT_END);
            let off_mem_rsvmap = 48u32; // 8-byte aligned after 40-byte header
            let rsvmap_size = 16u32; // terminating (0, 0) entry
            let off_dt_struct = off_mem_rsvmap + rsvmap_size;
            let size_dt_struct = self.struct_len as u32;
            let off_dt_strings = off_dt_struct + size_dt_struct;
            let size_dt_strings = self.strings_len as u32;
            let totalsize = off_dt_strings + size_dt_strings;

            out[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
            out[4..8].copy_from_slice(&totalsize.to_be_bytes());
            out[8..12].copy_from_slice(&off_dt_struct.to_be_bytes());
            out[12..16].copy_from_slice(&off_dt_strings.to_be_bytes());
            out[16..20].copy_from_slice(&off_mem_rsvmap.to_be_bytes());
            out[20..24].copy_from_slice(&FDT_VERSION.to_be_bytes());
            out[24..28].copy_from_slice(&16u32.to_be_bytes());
            out[28..32].copy_from_slice(&0u32.to_be_bytes());
            out[32..36].copy_from_slice(&size_dt_strings.to_be_bytes());
            out[36..40].copy_from_slice(&size_dt_struct.to_be_bytes());

            let s_start = off_dt_struct as usize;
            out[s_start..s_start + self.struct_len]
                .copy_from_slice(&self.struct_buf[..self.struct_len]);
            let str_start = off_dt_strings as usize;
            out[str_start..str_start + self.strings_len]
                .copy_from_slice(&self.strings_buf[..self.strings_len]);

            totalsize as usize
        }
    }

    fn build_moto_edge70_fusion_dtb(out: &mut [u8; 8192]) -> usize {
        let mut b = SyntheticFdtBuilder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", 2);
        b.prop_u32("#size-cells", 2);
        b.prop_str("model", "Motorola Edge 70 Fusion (SM7635)");

        // /chosen
        b.begin_node("chosen");
        b.prop_str(
            "bootargs",
            "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion",
        );
        b.prop_u64("linux,initrd-start", 0x9000_0000);
        b.prop_u64("linux,initrd-end", 0x9028_0000);
        b.end_node();

        // /memory@80000000 (8 GiB LPDDR5X)
        b.begin_node("memory@80000000");
        b.prop_str("device_type", "memory");
        b.prop_reg64(0x8000_0000, 8 * 1024 * 1024 * 1024);
        b.end_node();

        // /chosen-like simple-framebuffer (1272x2772 pOLED)
        b.begin_node("framebuffer@e1000000");
        b.prop_reg64(0xE100_0000, 1272 * 2772 * 4);
        b.prop_u32("width", 1272);
        b.prop_u32("height", 2772);
        b.prop_u32("stride", 1272 * 4);
        b.prop_str("format", "a8r8g8b8");
        // Intentionally place `compatible` AFTER `reg`/`width`/`height` to test ordering independence
        b.prop_str("compatible", "simple-framebuffer");
        b.end_node();

        // /soc with Qualcomm SM7635 peripherals
        b.begin_node("soc@0");
        b.prop_u32("#address-cells", 2);
        b.prop_u32("#size-cells", 2);

        b.begin_node("qcom,kgsl-3d0@3d00000");
        b.prop("compatible", b"qcom,sm7635-kgsl-3d0\0qcom,kgsl-3d0\0");
        b.prop_reg64(0x03D0_0000, 0x0004_0000);
        b.end_node();

        b.begin_node("qcom,ipa@3e00000");
        b.prop_str("compatible", "qcom,ipa");
        b.prop_reg64(0x03E0_0000, 0x0010_0000);
        b.end_node();

        b.begin_node("qcom,wcn6450@17110040");
        b.prop_str("compatible", "qcom,wcn6450");
        b.prop_reg64(0x1711_0040, 0x0001_0000);
        b.end_node();

        b.begin_node("qcom,qupv3@a80000");
        b.prop_str("compatible", "qcom,qupv3");
        b.prop_reg64(0x00A8_0000, 0x0000_4000);
        // Nested Goodix touchscreen controller under QUPv3
        b.prop_u32("#address-cells", 1);
        b.prop_u32("#size-cells", 0);
        b.begin_node("goodix-ts@5d");
        b.prop_str("compatible", "goodix,gt9916");
        b.prop_u32("reg", 0x5D);
        b.end_node();
        b.end_node();

        b.begin_node("ufshc@1d84000");
        b.prop_str("compatible", "qcom,ufshc");
        b.prop_reg64(0x01D8_4000, 0x0000_3000);
        b.end_node();

        b.begin_node("mdss-mdp@ae00000");
        b.prop_str("compatible", "qcom,mdss_mdp");
        b.prop_reg64(0x0AE0_0000, 0x0009_0000);
        b.end_node();

        b.end_node(); // /soc@0
        b.end_node(); // /
        b.finish(out)
    }

    #[test]
    fn parses_synthetic_moto_edge70_fusion_fdt_end_to_end() {
        let mut buf = [0u8; 8192];
        let len = build_moto_edge70_fusion_dtb(&mut buf);
        let parsed = parse_fdt(&buf[..len]).expect("synthetic FDT must parse cleanly");

        assert_eq!(parsed.header.magic, FDT_MAGIC);
        assert_eq!(parsed.header.version, FDT_VERSION);

        // /memory@80000000: 8 GiB RAM
        assert_eq!(parsed.memory_regions().len(), 1);
        assert_eq!(
            parsed.primary_memory(),
            Some(DtbMemoryRegion {
                base: 0x8000_0000,
                size: 8 * 1024 * 1024 * 1024,
            })
        );
        assert_eq!(parsed.total_memory_bytes(), 8 * 1024 * 1024 * 1024);

        // /chosen
        assert_eq!(
            parsed.chosen.bootargs(),
            "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion"
        );
        assert_eq!(parsed.chosen.initrd_start, Some(0x9000_0000));
        assert_eq!(parsed.chosen.initrd_end, Some(0x9028_0000));
        assert_eq!(parsed.chosen.initrd_size(), Some(0x0028_0000));

        // simple-framebuffer: 1272x2772
        let fb = parsed
            .framebuffer
            .expect("simple-framebuffer must be extracted");
        assert_eq!(fb.phys_base, 0xE100_0000);
        assert_eq!(fb.size_bytes, 1272 * 2772 * 4);
        assert_eq!(fb.width, 1272);
        assert_eq!(fb.height, 2772);
        assert_eq!(fb.stride_bytes, 1272 * 4);
        assert_eq!(fb.stride_pixels, 1272);
        assert_eq!(fb.format, PixelFormat::Bgr888);

        let fb_info = fb.to_framebuffer_info(0xFFFF_8000_E100_0000);
        assert_eq!(fb_info.width, 1272);
        assert_eq!(fb_info.height, 2772);
        assert_eq!(fb_info.pixel_format, PixelFormat::Bgr888);

        // Qualcomm SM7635 peripherals
        assert_eq!(
            parsed.peripherals.kgsl_3d0,
            Some(MmioRegion {
                base: 0x03D0_0000,
                size: 0x0004_0000
            })
        );
        assert_eq!(
            parsed.peripherals.ipa,
            Some(MmioRegion {
                base: 0x03E0_0000,
                size: 0x0010_0000
            })
        );
        assert_eq!(
            parsed.peripherals.wcn6450,
            Some(MmioRegion {
                base: 0x1711_0040,
                size: 0x0001_0000
            })
        );
        assert_eq!(
            parsed.peripherals.qupv3,
            Some(MmioRegion {
                base: 0x00A8_0000,
                size: 0x0000_4000
            })
        );
        assert_eq!(
            parsed.peripherals.goodix,
            Some(MmioRegion { base: 0x5D, size: 0 })
        );
        assert_eq!(
            parsed.peripherals.ufshc,
            Some(MmioRegion {
                base: 0x01D8_4000,
                size: 0x0000_3000
            })
        );
        assert_eq!(
            parsed.peripherals.mdss_mdp,
            Some(MmioRegion {
                base: 0x0AE0_0000,
                size: 0x0009_0000
            })
        );
        assert_eq!(parsed.peripherals.count(), 7);

        // Also validate raw pointer handoff path (`x0 = dtb_phys`)
        let via_ptr = unsafe { parse_fdt_from_ptr(buf.as_ptr()) }
            .expect("raw pointer FDT handoff must succeed");
        assert_eq!(via_ptr, parsed);
    }

    #[test]
    fn rejects_invalid_fdt_magic_and_truncated_blobs() {
        let mut bad = [0u8; 64];
        bad[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(parse_fdt(&bad), Err(HalError::Unsupported));

        let mut buf = [0u8; 8192];
        let len = build_moto_edge70_fusion_dtb(&mut buf);
        assert_eq!(parse_fdt(&buf[..len - 8]), Err(HalError::InvalidAlignment));
        assert_eq!(parse_fdt(&buf[..16]), Err(HalError::InvalidAlignment));
    }

    #[test]
    fn arm64_linux_image_header_roundtrip_and_validation() {
        let hdr = Arm64LinuxImageHeader::new(ARM64_DEFAULT_TEXT_OFFSET, 0x0012_3000);
        assert_eq!(hdr.magic, ARM64_IMAGE_MAGIC);
        assert_eq!(hdr.flags, 0x0A);
        assert!(hdr.is_little_endian());
        assert!(hdr.is_4k_pages());
        assert!(hdr.allows_any_ram_placement());
        assert_eq!(hdr.code0, ARM64_BRANCH_OVER_HEADER);

        let bytes = hdr.to_bytes();
        assert_eq!(&bytes[56..60], b"ARM\x64");
        let decoded = Arm64LinuxImageHeader::parse(&bytes).expect("header must decode");
        assert_eq!(decoded, hdr);

        // Corrupt magic and verify rejection
        let mut corrupt = bytes;
        corrupt[56] = b'X';
        assert_eq!(
            Arm64LinuxImageHeader::parse(&corrupt),
            Err(HalError::Unsupported)
        );
    }
}
