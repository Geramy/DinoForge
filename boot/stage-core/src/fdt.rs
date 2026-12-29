//! Pure `#![no_std]` Flattened Device Tree (FDT / DTB) parser.

use alloc::vec::Vec;
use runtime_abi::EarlyUartKind;

pub const FDT_MAGIC: u32 = 0xd00d_feed;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const MAX_FDT_TOTAL_SIZE: usize = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtMemoryRange {
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtUartInfo {
    pub base: u64,
    pub size: u64,
    pub kind: EarlyUartKind,
}

/// Zero-copy view over a validated Flattened Device Tree (DTB) blob.
#[derive(Debug, Clone, Copy)]
pub struct FdtView<'a> {
    bytes: &'a [u8],
    header: FdtHeader,
}

impl<'a> FdtView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.len() < 40 {
            return Err("FDT blob smaller than 40-byte header");
        }
        let header = FdtHeader {
            magic: be_u32(bytes, 0)?,
            totalsize: be_u32(bytes, 4)?,
            off_dt_struct: be_u32(bytes, 8)?,
            off_dt_strings: be_u32(bytes, 12)?,
            off_mem_rsvmap: be_u32(bytes, 16)?,
            version: be_u32(bytes, 20)?,
            last_comp_version: be_u32(bytes, 24)?,
            boot_cpuid_phys: be_u32(bytes, 28)?,
            size_dt_strings: be_u32(bytes, 32)?,
            size_dt_struct: be_u32(bytes, 36)?,
        };
        if header.magic != FDT_MAGIC {
            return Err("invalid FDT magic (expected 0xd00dfeed)");
        }
        let total = header.totalsize as usize;
        if total < 40 || total > bytes.len() {
            return Err("FDT totalsize out of bounds");
        }
        if header.last_comp_version > 17 {
            return Err("unsupported FDT last_comp_version");
        }
        let struct_end = (header.off_dt_struct as usize)
            .checked_add(header.size_dt_struct as usize)
            .ok_or("FDT struct block overflow")?;
        let str_end = (header.off_dt_strings as usize)
            .checked_add(header.size_dt_strings as usize)
            .ok_or("FDT strings block overflow")?;
        if struct_end > total || str_end > total || (header.off_mem_rsvmap as usize) > total {
            return Err("FDT section offsets exceed totalsize");
        }
        Ok(Self {
            bytes: &bytes[..total],
            header,
        })
    }

    /// Parses an FDT located at physical/identity pointer `ptr`.
    ///
    /// # Safety
    /// `ptr` must point to a readable, valid DTB header of at least `totalsize` bytes.
    pub unsafe fn from_raw_ptr(ptr: *const u8) -> Result<Self, &'static str> {
        if ptr.is_null() {
            return Err("null FDT pointer");
        }
        let hdr = unsafe { core::slice::from_raw_parts(ptr, 40) };
        if be_u32(hdr, 0)? != FDT_MAGIC {
            return Err("invalid FDT magic at pointer");
        }
        let total = be_u32(hdr, 4)? as usize;
        if !(40..=MAX_FDT_TOTAL_SIZE).contains(&total) {
            return Err("FDT totalsize out of reasonable range");
        }
        let full = unsafe { core::slice::from_raw_parts(ptr, total) };
        Self::parse(full)
    }

    pub const fn header(&self) -> FdtHeader {
        self.header
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn memory_reservations(&self) -> Vec<FdtMemoryRange> {
        let mut out = Vec::new();
        let mut off = self.header.off_mem_rsvmap as usize;
        while off + 16 <= self.bytes.len() {
            let base = be_u64(self.bytes, off).unwrap_or(0);
            let size = be_u64(self.bytes, off + 8).unwrap_or(0);
            if base == 0 && size == 0 {
                break;
            }
            out.push(FdtMemoryRange { base, size });
            off += 16;
        }
        out
    }

    pub fn root_model(&self) -> Option<&'a str> {
        self.property_str("/", "model")
    }

    pub fn chosen_bootargs(&self) -> Option<&'a str> {
        self.property_str("/chosen", "bootargs")
    }

    pub fn chosen_stdout_path(&self) -> Option<&'a str> {
        self.property_str("/chosen", "stdout-path")
    }

    pub fn chosen_initrd(&self) -> Option<FdtMemoryRange> {
        let start = self.property_u32_or_u64("/chosen", "linux,initrd-start")?;
        let end = self.property_u32_or_u64("/chosen", "linux,initrd-end")?;
        (end > start).then_some(FdtMemoryRange {
            base: start,
            size: end - start,
        })
    }

    pub fn property_bytes(&self, target_path: &str, prop_name: &str) -> Option<&'a [u8]> {
        let mut found = None;
        let _ = self.walk_nodes(|path, props| {
            if path == target_path {
                for (name, val) in props {
                    if *name == prop_name {
                        found = Some(*val);
                        return false;
                    }
                }
            }
            true
        });
        found
    }

    pub fn property_str(&self, target_path: &str, prop_name: &str) -> Option<&'a str> {
        let raw = self.property_bytes(target_path, prop_name)?;
        let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
        core::str::from_utf8(trimmed).ok()
    }

    fn property_u32_or_u64(&self, target_path: &str, prop_name: &str) -> Option<u64> {
        let raw = self.property_bytes(target_path, prop_name)?;
        if raw.len() == 8 {
            be_u64(raw, 0).ok()
        } else if raw.len() == 4 {
            be_u32(raw, 0).ok().map(u64::from)
        } else {
            None
        }
    }

    fn node_cells(&self, path: &str, def_ac: usize, def_sc: usize) -> (usize, usize) {
        let ac = self
            .property_bytes(path, "#address-cells")
            .and_then(|b| be_u32(b, 0).ok())
            .map(|v| v as usize)
            .unwrap_or(def_ac);
        let sc = self
            .property_bytes(path, "#size-cells")
            .and_then(|b| be_u32(b, 0).ok())
            .map(|v| v as usize)
            .unwrap_or(def_sc);
        (ac, sc)
    }

    /// Collects RAM physical ranges from `/memory` / `device_type = "memory"` nodes.
    pub fn memory_regions(&self) -> Vec<FdtMemoryRange> {
        let (ac, sc) = self.node_cells("/", 2, 2);
        let mut out = Vec::new();
        let _ = self.walk_nodes(|path, props| {
            let is_mem_node = path == "/memory"
                || path.starts_with("/memory@")
                || props
                    .iter()
                    .any(|(k, v)| *k == "device_type" && strip_nul(v) == b"memory");
            if is_mem_node
                && let Some((_, reg)) = props.iter().find(|(k, _)| *k == "reg")
            {
                parse_reg_ranges(reg, ac, sc, &mut out);
            }
            true
        });
        out
    }

    /// Searches `/soc` or root children for a PL011 or NS16550 MMIO UART node.
    pub fn find_uart(&self) -> Option<FdtUartInfo> {
        let (root_ac, root_sc) = self.node_cells("/", 2, 2);
        let (soc_ac, soc_sc) = self.node_cells("/soc", root_ac, root_sc);

        let mut match_uart = None;
        let _ = self.walk_nodes(|path, props| {
            let Some((_, compat)) = props.iter().find(|(k, _)| *k == "compatible") else {
                return true;
            };
            let kind = if contains_compat(compat, b"arm,pl011") {
                EarlyUartKind::Pl011Mmio
            } else if contains_compat(compat, b"ns16550")
                || contains_compat(compat, b"snps,dw-apb-uart")
            {
                EarlyUartKind::Ns16550Mmio
            } else {
                return true;
            };

            if let Some((_, reg)) = props.iter().find(|(k, _)| *k == "reg") {
                let (ac, sc) = if path.starts_with("/soc/") {
                    (soc_ac, soc_sc)
                } else {
                    (root_ac, root_sc)
                };
                let mut ranges = Vec::new();
                parse_reg_ranges(reg, ac, sc, &mut ranges);
                if let Some(first) = ranges.first() {
                    match_uart = Some(FdtUartInfo {
                        base: first.base,
                        size: first.size,
                        kind,
                    });
                    return false;
                }
            }
            true
        });
        match_uart
    }

    fn walk_nodes<F>(&self, mut visitor: F) -> Result<(), &'static str>
    where
        F: FnMut(&str, &[(&'a str, &'a [u8])]) -> bool,
    {
        let struct_start = self.header.off_dt_struct as usize;
        let struct_end = struct_start + (self.header.size_dt_struct as usize);
        let strings_start = self.header.off_dt_strings as usize;
        let strings_end = strings_start + (self.header.size_dt_strings as usize);
        let strings = &self.bytes[strings_start..strings_end];

        let mut cursor = struct_start;
        let mut path_stack: Vec<&'a str> = Vec::new();
        let mut current_props: Vec<(&'a str, &'a [u8])> = Vec::new();
        let mut has_pending_node = false;

        while cursor + 4 <= struct_end {
            let tok = be_u32(self.bytes, cursor)?;
            cursor += 4;
            match tok {
                FDT_NOP => {}
                FDT_BEGIN_NODE => {
                    if has_pending_node {
                        let path = build_path(&path_stack);
                        if !visitor(&path, &current_props) {
                            return Ok(());
                        }
                        current_props.clear();
                    }
                    let name = read_cstr(self.bytes, cursor, struct_end)?;
                    cursor = align4(cursor + name.len() + 1);
                    let name_str = core::str::from_utf8(name).unwrap_or("");
                    path_stack.push(name_str);
                    has_pending_node = true;
                }
                FDT_PROP => {
                    if cursor + 8 > struct_end {
                        return Err("truncated FDT_PROP");
                    }
                    let len = be_u32(self.bytes, cursor)? as usize;
                    let nameoff = be_u32(self.bytes, cursor + 4)? as usize;
                    cursor += 8;
                    let val_end = cursor.checked_add(len).ok_or("FDT_PROP overflow")?;
                    if val_end > struct_end || nameoff >= strings.len() {
                        return Err("FDT_PROP out of bounds");
                    }
                    let pname = read_cstr(strings, nameoff, strings.len())?;
                    let pname_str = core::str::from_utf8(pname).unwrap_or("");
                    current_props.push((pname_str, &self.bytes[cursor..val_end]));
                    cursor = align4(val_end);
                }
                FDT_END_NODE => {
                    if has_pending_node {
                        let path = build_path(&path_stack);
                        if !visitor(&path, &current_props) {
                            return Ok(());
                        }
                        current_props.clear();
                        has_pending_node = false;
                    }
                    path_stack.pop();
                }
                FDT_END => break,
                _ => return Err("unknown FDT token"),
            }
        }
        Ok(())
    }
}

fn build_path(stack: &[&str]) -> alloc::string::String {
    if stack.len() <= 1 {
        return alloc::string::String::from("/");
    }
    let mut out = alloc::string::String::new();
    for seg in &stack[1..] {
        out.push('/');
        out.push_str(seg);
    }
    out
}

fn align4(v: usize) -> usize {
    (v + 3) & !3
}

fn be_u32(buf: &[u8], off: usize) -> Result<u32, &'static str> {
    let b = buf.get(off..off + 4).ok_or("unexpected EOF reading FDT u32")?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be_u64(buf: &[u8], off: usize) -> Result<u64, &'static str> {
    let b = buf.get(off..off + 8).ok_or("unexpected EOF reading FDT u64")?;
    Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn read_cstr(buf: &[u8], start: usize, limit: usize) -> Result<&[u8], &'static str> {
    let slice = buf.get(start..limit.min(buf.len())).ok_or("FDT cstr OOB")?;
    let len = slice.iter().position(|&b| b == 0).ok_or("unterminated FDT string")?;
    Ok(&slice[..len])
}

fn strip_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or(bytes)
}

fn contains_compat(prop: &[u8], needle: &[u8]) -> bool {
    prop.split(|&b| b == 0).any(|entry| entry == needle)
}

fn read_cells(buf: &[u8], off: usize, cells: usize) -> Option<u64> {
    match cells {
        1 => be_u32(buf, off).ok().map(u64::from),
        2 => be_u64(buf, off).ok(),
        _ => None,
    }
}

fn parse_reg_ranges(reg: &[u8], ac: usize, sc: usize, out: &mut Vec<FdtMemoryRange>) {
    let stride = (ac + sc) * 4;
    if stride == 0 || ac == 0 || sc == 0 {
        return;
    }
    let mut off = 0usize;
    while off + stride <= reg.len() {
        if let (Some(base), Some(size)) = (read_cells(reg, off, ac), read_cells(reg, off + ac * 4, sc))
            && size > 0
        {
            out.push(FdtMemoryRange { base, size });
        }
        off += stride;
    }
}
