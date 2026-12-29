//! Zero-allocation Flattened DeviceTree (FDT v17) parser for Qualcomm ABL / `fastboot boot`.
//!
//! Extracts `/memory@*`, `/reserved-memory`, `/chosen` (`bootargs`, `linux,initrd-start/end`,
//! `stdout-path`, `kaslr-seed`), `simple-framebuffer`, and early serial UART nodes from `x0`.

use runtime_abi::{FramebufferInfo, PixelFormat};

use crate::fdt_nodes::{
    NodeFrame, commit_node, parse_be_u32, parse_be_u32_or_u64, read_be_u32, read_cstr, trim_nuls,
};
use crate::mmio::{AndroidUartKind, MmioRegion};

pub const FDT_MAGIC: u32 = 0xD00D_FEED;
pub const FDT_MIN_VERSION: u32 = 16;
pub const FDT_VERSION: u32 = 17;
pub const FDT_HEADER_SIZE: usize = 40;
pub const FDT_MAX_TOTAL_SIZE: usize = 16 * 1024 * 1024;

pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
pub const FDT_END_NODE: u32 = 0x0000_0002;
pub const FDT_PROP: u32 = 0x0000_0003;
pub const FDT_NOP: u32 = 0x0000_0004;
pub const FDT_END: u32 = 0x0000_0009;

pub const MAX_MEMORY_REGIONS: usize = 16;
pub const MAX_RESERVED_REGIONS: usize = 16;
pub const MAX_BOOTARGS_LEN: usize = 512;
pub const MAX_STDOUT_PATH_LEN: usize = 128;
const MAX_NODE_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    NullPointer,
    Truncated,
    BadMagic,
    UnsupportedVersion,
    MalformedStructure,
}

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
    pub fn parse(dtb: &[u8]) -> Result<Self, FdtError> {
        if dtb.len() < FDT_HEADER_SIZE {
            return Err(FdtError::Truncated);
        }
        let magic = read_be_u32(dtb, 0);
        if magic != FDT_MAGIC {
            return Err(FdtError::BadMagic);
        }
        let totalsize = read_be_u32(dtb, 4);
        let off_dt_struct = read_be_u32(dtb, 8);
        let off_dt_strings = read_be_u32(dtb, 12);
        let off_mem_rsvmap = read_be_u32(dtb, 16);
        let version = read_be_u32(dtb, 20);
        let last_comp_version = read_be_u32(dtb, 24);
        let boot_cpuid_phys = read_be_u32(dtb, 28);
        let size_dt_strings = read_be_u32(dtb, 32);
        let size_dt_struct = read_be_u32(dtb, 36);

        if (totalsize as usize) < FDT_HEADER_SIZE || (totalsize as usize) > dtb.len() {
            return Err(FdtError::Truncated);
        }
        if version < FDT_MIN_VERSION || last_comp_version > FDT_VERSION {
            return Err(FdtError::UnsupportedVersion);
        }
        if (off_dt_struct & 3) != 0 {
            return Err(FdtError::MalformedStructure);
        }
        let struct_end = (off_dt_struct as usize)
            .checked_add(size_dt_struct as usize)
            .ok_or(FdtError::MalformedStructure)?;
        let strings_end = (off_dt_strings as usize)
            .checked_add(size_dt_strings as usize)
            .ok_or(FdtError::MalformedStructure)?;
        if struct_end > totalsize as usize || strings_end > totalsize as usize {
            return Err(FdtError::MalformedStructure);
        }
        if (off_mem_rsvmap as usize) > totalsize as usize {
            return Err(FdtError::MalformedStructure);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtRange {
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AblChosenInfo {
    bootargs_buf: [u8; MAX_BOOTARGS_LEN],
    bootargs_len: usize,
    stdout_buf: [u8; MAX_STDOUT_PATH_LEN],
    stdout_len: usize,
    pub initrd_start: Option<u64>,
    pub initrd_end: Option<u64>,
    pub kaslr_seed: Option<u64>,
}

impl AblChosenInfo {
    pub const fn empty() -> Self {
        Self {
            bootargs_buf: [0; MAX_BOOTARGS_LEN],
            bootargs_len: 0,
            stdout_buf: [0; MAX_STDOUT_PATH_LEN],
            stdout_len: 0,
            initrd_start: None,
            initrd_end: None,
            kaslr_seed: None,
        }
    }

    pub fn bootargs(&self) -> &str {
        core::str::from_utf8(&self.bootargs_buf[..self.bootargs_len]).unwrap_or("")
    }

    pub fn stdout_path(&self) -> &str {
        core::str::from_utf8(&self.stdout_buf[..self.stdout_len]).unwrap_or("")
    }

    pub fn initrd_size(&self) -> Option<u64> {
        self.initrd_end?.checked_sub(self.initrd_start?)
    }

    fn set_bootargs(&mut self, raw: &[u8]) {
        let s = trim_nuls(raw);
        let n = s.len().min(MAX_BOOTARGS_LEN);
        self.bootargs_buf[..n].copy_from_slice(&s[..n]);
        self.bootargs_len = n;
    }

    fn set_stdout_path(&mut self, raw: &[u8]) {
        let s = trim_nuls(raw);
        let n = s.len().min(MAX_STDOUT_PATH_LEN);
        self.stdout_buf[..n].copy_from_slice(&s[..n]);
        self.stdout_len = n;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleFbDescriptor {
    pub phys_base: u64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub stride_pixels: u32,
    pub format: PixelFormat,
}

impl SimpleFbDescriptor {
    pub const fn to_framebuffer_info(&self, hhdm_offset: u64) -> FramebufferInfo {
        FramebufferInfo {
            phys_base: self.phys_base,
            virt_base: hhdm_offset.saturating_add(self.phys_base),
            size_bytes: self.size_bytes,
            width: self.width,
            height: self.height,
            stride_pixels: self.stride_pixels,
            pixel_format: self.format,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AblDeviceTree {
    pub header: FdtHeader,
    pub memory_regions: [FdtRange; MAX_MEMORY_REGIONS],
    pub memory_count: usize,
    pub reserved_regions: [FdtRange; MAX_RESERVED_REGIONS],
    pub reserved_count: usize,
    pub chosen: AblChosenInfo,
    pub framebuffer: Option<SimpleFbDescriptor>,
    pub uart_mmio: Option<MmioRegion>,
    pub uart_kind: AndroidUartKind,
}

impl AblDeviceTree {
    pub fn memory_slice(&self) -> &[FdtRange] {
        &self.memory_regions[..self.memory_count]
    }

    pub fn reserved_slice(&self) -> &[FdtRange] {
        &self.reserved_regions[..self.reserved_count]
    }

    pub fn total_memory_bytes(&self) -> u64 {
        self.memory_slice()
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.size))
    }

    pub fn max_phys_addr(&self) -> u64 {
        self.memory_slice()
            .iter()
            .fold(0u64, |acc, r| acc.max(r.base.saturating_add(r.size)))
    }
}

pub fn parse_abl_fdt(dtb: &[u8]) -> Result<AblDeviceTree, FdtError> {
    let header = FdtHeader::parse(dtb)?;
    let struct_start = header.off_dt_struct as usize;
    let struct_end = struct_start + header.size_dt_struct as usize;
    let strings_start = header.off_dt_strings as usize;
    let strings_end = strings_start + header.size_dt_strings as usize;
    let struct_block = &dtb[struct_start..struct_end];
    let strings_block = &dtb[strings_start..strings_end];

    let mut out = AblDeviceTree {
        header,
        memory_regions: [FdtRange { base: 0, size: 0 }; MAX_MEMORY_REGIONS],
        memory_count: 0,
        reserved_regions: [FdtRange { base: 0, size: 0 }; MAX_RESERVED_REGIONS],
        reserved_count: 0,
        chosen: AblChosenInfo::empty(),
        framebuffer: None,
        uart_mmio: None,
        uart_kind: AndroidUartKind::None,
    };

    let mut stack = [NodeFrame::empty(); MAX_NODE_DEPTH];
    let mut depth = 0usize;
    let mut off = 0usize;
    let mut saw_end = false;

    while off + 4 <= struct_block.len() {
        let token = read_be_u32(struct_block, off);
        off += 4;
        match token {
            FDT_BEGIN_NODE => {
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    commit_node(&mut stack[depth - 1], depth - 1, &mut out);
                }
                let name_bytes = read_cstr(struct_block, off)?;
                off = (off + name_bytes.len() + 1 + 3) & !3;
                if off > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let name = core::str::from_utf8(name_bytes).unwrap_or("");
                let (my_addr_cells, my_size_cells, parent_rsv) = if depth == 0 {
                    (2, 1, false)
                } else {
                    let p = &stack[(depth - 1).min(MAX_NODE_DEPTH - 1)];
                    (
                        p.child_addr_cells,
                        p.child_size_cells,
                        p.in_reserved_mem || (depth - 1 == 1 && p.name == "reserved-memory"),
                    )
                };
                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame {
                        name,
                        my_addr_cells,
                        my_size_cells,
                        in_reserved_mem: parent_rsv,
                        ..NodeFrame::empty()
                    };
                }
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(FdtError::MalformedStructure);
                }
                depth -= 1;
                if depth < MAX_NODE_DEPTH {
                    commit_node(&mut stack[depth], depth, &mut out);
                }
            }
            FDT_PROP => {
                if off + 8 > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let prop_len = read_be_u32(struct_block, off) as usize;
                let nameoff = read_be_u32(struct_block, off + 4) as usize;
                off += 8;
                let val_end = off.checked_add(prop_len).ok_or(FdtError::MalformedStructure)?;
                if val_end > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let val = &struct_block[off..val_end];
                off = (val_end + 3) & !3;
                if off > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let prop_name =
                    core::str::from_utf8(read_cstr(strings_block, nameoff)?).unwrap_or("");
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    let node = &mut stack[depth - 1];
                    match prop_name {
                        "#address-cells" => {
                            if let Some(v) = parse_be_u32(val) {
                                node.child_addr_cells = v;
                            }
                        }
                        "#size-cells" => {
                            if let Some(v) = parse_be_u32(val) {
                                node.child_size_cells = v;
                            }
                        }
                        "compatible" => node.compatible = val,
                        "device_type" => node.device_type = val,
                        "reg" => node.reg = val,
                        "width" => node.fb_width = parse_be_u32(val),
                        "height" => node.fb_height = parse_be_u32(val),
                        "stride" => node.fb_stride = parse_be_u32(val),
                        "format" => node.fb_format = val,
                        "bootargs" if depth == 2 && node.name == "chosen" => {
                            out.chosen.set_bootargs(val);
                        }
                        "stdout-path" if depth == 2 && node.name == "chosen" => {
                            out.chosen.set_stdout_path(val);
                        }
                        "linux,initrd-start" if depth == 2 && node.name == "chosen" => {
                            out.chosen.initrd_start = parse_be_u32_or_u64(val);
                        }
                        "linux,initrd-end" if depth == 2 && node.name == "chosen" => {
                            out.chosen.initrd_end = parse_be_u32_or_u64(val);
                        }
                        "kaslr-seed" if depth == 2 && node.name == "chosen" => {
                            out.chosen.kaslr_seed = parse_be_u32_or_u64(val);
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
            _ => return Err(FdtError::MalformedStructure),
        }
    }

    if !saw_end || depth != 0 {
        return Err(FdtError::MalformedStructure);
    }
    Ok(out)
}

/// # Safety
/// `dtb_phys` must be a valid mapped physical/virtual address pointing to an FDT blob.
pub unsafe fn parse_abl_fdt_from_ptr(dtb_phys: u64) -> Result<AblDeviceTree, FdtError> {
    if dtb_phys == 0 {
        return Err(FdtError::NullPointer);
    }
    let ptr = dtb_phys as *const u8;
    let hdr = unsafe { core::slice::from_raw_parts(ptr, FDT_HEADER_SIZE) };
    if read_be_u32(hdr, 0) != FDT_MAGIC {
        return Err(FdtError::BadMagic);
    }
    let totalsize = read_be_u32(hdr, 4) as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > FDT_MAX_TOTAL_SIZE {
        return Err(FdtError::Truncated);
    }
    let full = unsafe { core::slice::from_raw_parts(ptr, totalsize) };
    parse_abl_fdt(full)
}
