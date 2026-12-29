//! Flattened DeviceTree (FDT v17) header validation and structure-block parser.

use kernel_hal::HalError;

use super::devices::{commit_node, parse_be_u32, parse_be_u32_or_u64, read_be_u32};
use super::types::{
    ChosenInfo, DtbMemoryRegion, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_SIZE, FDT_MAGIC,
    FDT_MAX_TOTAL_SIZE, FDT_MIN_VERSION, FDT_NOP, FDT_PROP, FDT_VERSION, MAX_MEMORY_REGIONS,
    ParsedDeviceTree, PlatformPeripherals,
};

/// Maximum DeviceTree nesting depth tracked during parsing.
const MAX_NODE_DEPTH: usize = 16;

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

/// Per-node transient state stored on the fixed-depth parser stack.
#[derive(Clone, Copy)]
pub(super) struct NodeFrame<'a> {
    pub(super) name: &'a str,
    /// `#address-cells` for direct children of this node.
    pub(super) child_addr_cells: u32,
    /// `#size-cells` for direct children of this node.
    pub(super) child_size_cells: u32,
    /// Parent's `#address-cells` governing this node's `reg` property.
    pub(super) my_addr_cells: u32,
    /// Parent's `#size-cells` governing this node's `reg` property.
    pub(super) my_size_cells: u32,
    pub(super) compatible: &'a [u8],
    pub(super) device_type: &'a [u8],
    pub(super) reg: &'a [u8],
    pub(super) fb_width: Option<u32>,
    pub(super) fb_height: Option<u32>,
    pub(super) fb_stride: Option<u32>,
    pub(super) fb_format: &'a [u8],
    pub(super) committed: bool,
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

#[inline]
const fn align_up_4(v: usize) -> usize {
    (v + 3) & !3
}
