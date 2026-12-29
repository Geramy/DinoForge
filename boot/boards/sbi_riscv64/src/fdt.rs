//! Zero-alloc FDT v17 parser for RISC-V OpenSBI (`a1 = dtb_ptr`).
//!
//! Extracts `/memory@*`, `/reserved-memory`, `/chosen` (`bootargs`, `linux,initrd-start/end`),
//! `/cpus/timebase-frequency` + hart count, `ns16550a` UART, PLIC, and `simple-framebuffer`.

use runtime_abi::FramebufferInfo;

use crate::fdt_nodes::{
    NodeFrame, commit_node, parse_be_u32, parse_be_u32_or_u64, read_be_u32, read_cstr, trim_nuls,
};
use crate::mmio::MmioRegion;

pub const FDT_MAGIC: u32 = 0xD00D_FEED;
pub const FDT_HEADER_SIZE: usize = 40;
pub const FDT_MAX_TOTAL_SIZE: usize = 16 * 1024 * 1024;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

pub const MAX_MEMORY_REGIONS: usize = 16;
pub const MAX_RESERVED_REGIONS: usize = 16;
pub const MAX_BOOTARGS_LEN: usize = 512;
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
pub struct FdtRange {
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiscvDeviceTree {
    pub totalsize: u32,
    pub cpu_count: usize,
    pub timebase_hz: u64,
    pub memory_regions: [FdtRange; MAX_MEMORY_REGIONS],
    pub memory_count: usize,
    pub reserved_regions: [FdtRange; MAX_RESERVED_REGIONS],
    pub reserved_count: usize,
    pub bootargs_buf: [u8; MAX_BOOTARGS_LEN],
    pub bootargs_len: usize,
    pub initrd_start: Option<u64>,
    pub initrd_end: Option<u64>,
    pub uart: Option<MmioRegion>,
    pub uart_reg_shift: u8,
    pub plic: Option<MmioRegion>,
    pub framebuffer: Option<FramebufferInfo>,
}

impl RiscvDeviceTree {
    pub fn bootargs(&self) -> &str {
        core::str::from_utf8(&self.bootargs_buf[..self.bootargs_len]).unwrap_or("")
    }

    pub fn memory_slice(&self) -> &[FdtRange] {
        &self.memory_regions[..self.memory_count]
    }

    pub fn reserved_slice(&self) -> &[FdtRange] {
        &self.reserved_regions[..self.reserved_count]
    }

    pub fn initrd_size(&self) -> Option<u64> {
        self.initrd_end?.checked_sub(self.initrd_start?)
    }

    pub fn max_phys_addr(&self) -> u64 {
        self.memory_slice()
            .iter()
            .fold(0u64, |acc, r| acc.max(r.base.saturating_add(r.size)))
    }
}

pub fn parse_riscv_fdt(dtb: &[u8], hhdm_offset: u64) -> Result<RiscvDeviceTree, FdtError> {
    if dtb.len() < FDT_HEADER_SIZE {
        return Err(FdtError::Truncated);
    }
    if read_be_u32(dtb, 0) != FDT_MAGIC {
        return Err(FdtError::BadMagic);
    }
    let totalsize = read_be_u32(dtb, 4);
    let off_struct = read_be_u32(dtb, 8) as usize;
    let off_strings = read_be_u32(dtb, 12) as usize;
    let version = read_be_u32(dtb, 20);
    let last_comp = read_be_u32(dtb, 24);
    let size_strings = read_be_u32(dtb, 32) as usize;
    let size_struct = read_be_u32(dtb, 36) as usize;

    if (totalsize as usize) < FDT_HEADER_SIZE || (totalsize as usize) > dtb.len() {
        return Err(FdtError::Truncated);
    }
    if version < 16 || last_comp > 17 {
        return Err(FdtError::UnsupportedVersion);
    }
    if off_struct + size_struct > totalsize as usize
        || off_strings + size_strings > totalsize as usize
    {
        return Err(FdtError::MalformedStructure);
    }

    let struct_block = &dtb[off_struct..off_struct + size_struct];
    let strings_block = &dtb[off_strings..off_strings + size_strings];

    let mut out = RiscvDeviceTree {
        totalsize,
        cpu_count: 0,
        timebase_hz: 10_000_000,
        memory_regions: [FdtRange { base: 0, size: 0 }; MAX_MEMORY_REGIONS],
        memory_count: 0,
        reserved_regions: [FdtRange { base: 0, size: 0 }; MAX_RESERVED_REGIONS],
        reserved_count: 0,
        bootargs_buf: [0; MAX_BOOTARGS_LEN],
        bootargs_len: 0,
        initrd_start: None,
        initrd_end: None,
        uart: None,
        uart_reg_shift: 0,
        plic: None,
        framebuffer: None,
    };

    let mut stack = [NodeFrame::empty(); MAX_NODE_DEPTH];
    let mut depth = 0usize;
    let mut off = 0usize;
    let mut saw_end = false;

    while off + 4 <= struct_block.len() {
        let tok = read_be_u32(struct_block, off);
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    commit_node(&mut stack[depth - 1], depth - 1, hhdm_offset, &mut out);
                }
                let name_bytes = read_cstr(struct_block, off)?;
                off = (off + name_bytes.len() + 1 + 3) & !3;
                if off > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let name = core::str::from_utf8(name_bytes).unwrap_or("");
                let (my_ac, my_sc, in_rsv) = if depth == 0 {
                    (2, 2, false)
                } else {
                    let p = &stack[(depth - 1).min(MAX_NODE_DEPTH - 1)];
                    (
                        p.child_ac,
                        p.child_sc,
                        p.in_reserved || (depth - 1 == 1 && p.name == "reserved-memory"),
                    )
                };
                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame {
                        name,
                        my_ac,
                        my_sc,
                        in_reserved: in_rsv,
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
                    commit_node(&mut stack[depth], depth, hhdm_offset, &mut out);
                }
            }
            FDT_PROP => {
                if off + 8 > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let len = read_be_u32(struct_block, off) as usize;
                let nameoff = read_be_u32(struct_block, off + 4) as usize;
                off += 8;
                let val_end = off.checked_add(len).ok_or(FdtError::MalformedStructure)?;
                if val_end > struct_block.len() {
                    return Err(FdtError::MalformedStructure);
                }
                let val = &struct_block[off..val_end];
                off = (val_end + 3) & !3;
                let pname = core::str::from_utf8(read_cstr(strings_block, nameoff)?).unwrap_or("");
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    let node = &mut stack[depth - 1];
                    match pname {
                        "#address-cells" => {
                            if let Some(v) = parse_be_u32(val) {
                                node.child_ac = v;
                            }
                        }
                        "#size-cells" => {
                            if let Some(v) = parse_be_u32(val) {
                                node.child_sc = v;
                            }
                        }
                        "compatible" => node.compat = val,
                        "device_type" => node.dev_type = val,
                        "reg" => node.reg = val,
                        "reg-shift" => node.reg_shift = parse_be_u32(val),
                        "timebase-frequency" => {
                            if let Some(hz) = parse_be_u32_or_u64(val) {
                                out.timebase_hz = hz;
                            }
                        }
                        "width" => node.fb_w = parse_be_u32(val),
                        "height" => node.fb_h = parse_be_u32(val),
                        "stride" => node.fb_stride = parse_be_u32(val),
                        "format" => node.fb_fmt = val,
                        "bootargs" if depth == 2 && node.name == "chosen" => {
                            let s = trim_nuls(val);
                            let n = s.len().min(MAX_BOOTARGS_LEN);
                            out.bootargs_buf[..n].copy_from_slice(&s[..n]);
                            out.bootargs_len = n;
                        }
                        "linux,initrd-start" if depth == 2 && node.name == "chosen" => {
                            out.initrd_start = parse_be_u32_or_u64(val);
                        }
                        "linux,initrd-end" if depth == 2 && node.name == "chosen" => {
                            out.initrd_end = parse_be_u32_or_u64(val);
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
/// `dtb_ptr` must be a valid mapped physical/virtual pointer to an FDT blob.
pub unsafe fn parse_riscv_fdt_from_ptr(
    dtb_ptr: u64,
    hhdm_offset: u64,
) -> Result<RiscvDeviceTree, FdtError> {
    if dtb_ptr == 0 {
        return Err(FdtError::NullPointer);
    }
    let ptr = dtb_ptr as *const u8;
    let hdr = unsafe { core::slice::from_raw_parts(ptr, FDT_HEADER_SIZE) };
    if read_be_u32(hdr, 0) != FDT_MAGIC {
        return Err(FdtError::BadMagic);
    }
    let totalsize = read_be_u32(hdr, 4) as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > FDT_MAX_TOTAL_SIZE {
        return Err(FdtError::Truncated);
    }
    let full = unsafe { core::slice::from_raw_parts(ptr, totalsize) };
    parse_riscv_fdt(full, hhdm_offset)
}
