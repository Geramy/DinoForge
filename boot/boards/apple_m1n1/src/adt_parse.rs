//! Apple Device Tree (ADT) recursive binary walker and `reg` decoder.

use runtime_abi::PixelFormat;

use crate::adt::{
    AdtError, AdtMemoryRange, AicDescriptor, DartDescriptor, DcpSimpleFbDescriptor,
    MAX_ADT_BOOTARGS_LEN, MAX_ADT_DARTS, MAX_ADT_MEMORY_REGIONS, ParsedAdt,
};
use crate::mmio::MmioRegion;

const MAX_ADT_DEPTH: usize = 12;

/// Parses an Apple Device Tree (ADT) binary blob from `m1n1` / iBoot.
pub fn parse_adt(adt: &[u8]) -> Result<ParsedAdt, AdtError> {
    let mut out = ParsedAdt::empty();
    let mut cursor = 0usize;
    parse_node(adt, &mut cursor, 0, 2, 2, &mut out)?;
    Ok(out)
}

/// # Safety
/// `adt_ptr` must point to a valid mapped Apple Device Tree blob of `size` bytes.
pub unsafe fn parse_adt_from_ptr(adt_ptr: u64, size: usize) -> Result<ParsedAdt, AdtError> {
    if adt_ptr == 0 {
        return Err(AdtError::NullPointer);
    }
    let slice = unsafe { core::slice::from_raw_parts(adt_ptr as *const u8, size) };
    parse_adt(slice)
}

fn parse_node(
    adt: &[u8],
    cursor: &mut usize,
    depth: usize,
    parent_ac: u32,
    parent_sc: u32,
    out: &mut ParsedAdt,
) -> Result<(), AdtError> {
    if depth >= MAX_ADT_DEPTH {
        return Err(AdtError::DepthExceeded);
    }
    let n_props = read_le_u32(adt, *cursor)? as usize;
    let n_children = read_le_u32(adt, *cursor + 4)? as usize;
    *cursor += 8;
    out.node_count += 1;

    let mut node_name: &[u8] = b"";
    let mut compat: &[u8] = b"";
    let mut reg: &[u8] = b"";
    let mut dev_type: &[u8] = b"";
    let mut child_ac = 2u32;
    let mut child_sc = 2u32;
    let mut fb_w: Option<u32> = None;
    let mut fb_h: Option<u32> = None;
    let mut fb_stride: Option<u32> = None;
    let mut fb_depth: Option<u32> = None;
    let mut initrd_start: Option<u64> = None;
    let mut initrd_size: Option<u64> = None;
    let mut vram_range: Option<AdtMemoryRange> = None;

    for _ in 0..n_props {
        if *cursor + 36 > adt.len() {
            return Err(AdtError::Truncated);
        }
        let pname = trim_nuls(&adt[*cursor..*cursor + 32]);
        let raw_len = read_le_u32(adt, *cursor + 32)?;
        let len = (raw_len & 0x7FFF_FFFF) as usize;
        *cursor += 36;
        let padded = (len + 3) & !3;
        let end = cursor.checked_add(padded).ok_or(AdtError::MalformedProperty)?;
        if end > adt.len() {
            return Err(AdtError::Truncated);
        }
        let val = &adt[*cursor..*cursor + len];
        *cursor = end;

        match pname {
            b"name" => node_name = trim_nuls(val),
            b"compatible" => compat = val,
            b"device_type" => dev_type = trim_nuls(val),
            b"reg" => reg = val,
            b"#address-cells" => child_ac = read_le_u32_slice(val).unwrap_or(child_ac),
            b"#size-cells" => child_sc = read_le_u32_slice(val).unwrap_or(child_sc),
            b"boot-args" => {
                let s = trim_nuls(val);
                let n = s.len().min(MAX_ADT_BOOTARGS_LEN);
                out.boot_args_buf[..n].copy_from_slice(&s[..n]);
                out.boot_args_len = n;
            }
            b"dram-base" => out.dram_base = read_le_u64_slice(val),
            b"dram-size" => out.dram_size = read_le_u64_slice(val),
            b"linux,initrd-start" | b"ramdisk-base" => initrd_start = read_le_u64_slice(val),
            b"linux,initrd-size" | b"ramdisk-size" => initrd_size = read_le_u64_slice(val),
            b"VRAM" if val.len() >= 16 => {
                if let (Some(b), Some(sz)) =
                    (read_le_u64_slice(&val[0..8]), read_le_u64_slice(&val[8..16]))
                {
                    vram_range = Some(AdtMemoryRange { base: b, size: sz });
                }
            }
            b"width" => fb_w = read_le_u32_slice(val),
            b"height" => fb_h = read_le_u32_slice(val),
            b"stride" => fb_stride = read_le_u32_slice(val),
            b"depth" => fb_depth = read_le_u32_slice(val),
            _ => {}
        }
    }

    if let (Some(s), Some(sz)) = (initrd_start, initrd_size) {
        out.initrd_range = Some(AdtMemoryRange { base: s, size: sz });
    }
    if dev_type == b"cpu" || (node_name.starts_with(b"cpu") && node_name != b"cpus") {
        out.cpu_count += 1;
    }

    let first_reg = parse_first_reg(reg, parent_ac, parent_sc);

    if node_name == b"memory" || dev_type == b"memory" {
        parse_all_regs(reg, parent_ac, parent_sc, |base, size| {
            if size > 0 && out.memory_range_count < MAX_ADT_MEMORY_REGIONS {
                out.memory_ranges[out.memory_range_count] = AdtMemoryRange { base, size };
                out.memory_range_count += 1;
            }
        });
    } else if let (Some(b), Some(s)) = (out.dram_base, out.dram_size)
        && out.memory_range_count == 0
        && s > 0
    {
        out.memory_ranges[0] = AdtMemoryRange { base: b, size: s };
        out.memory_range_count = 1;
    }

    if (compat_contains(compat, b"apple,aic") || node_name == b"aic")
        && let Some((base, size)) = first_reg
    {
        let version = if compat_contains(compat, b"apple,aic3") {
            3
        } else if compat_contains(compat, b"apple,aic2") {
            2
        } else {
            1
        };
        out.aic = Some(AicDescriptor {
            mmio: MmioRegion::live(base, size),
            version,
        });
    }

    if (compat_contains(compat, b"dart") || node_name.starts_with(b"dart"))
        && let Some((base, size)) = first_reg
        && out.dart_count < MAX_ADT_DARTS
    {
        let mut desc = DartDescriptor::empty();
        desc.mmio = MmioRegion::live(base, size);
        let n = node_name.len().min(32);
        desc.name[..n].copy_from_slice(&node_name[..n]);
        desc.name_len = n;
        desc.is_t8110_or_newer = compat_contains(compat, b"t8110")
            || compat_contains(compat, b"t6020")
            || compat_contains(compat, b"t8122");
        out.darts[out.dart_count] = desc;
        out.dart_count += 1;
    }

    if (compat_contains(compat, b"dcp") || node_name == b"dcp" || node_name.starts_with(b"dcp"))
        && let Some((base, size)) = first_reg
        && out.dcp_mailbox.is_none()
    {
        out.dcp_mailbox = Some(MmioRegion::live(base, size));
    }

    if (compat_contains(compat, b"s5l-uart")
        || compat_contains(compat, b"uart-1,samsung")
        || node_name == b"uart0")
        && let Some((base, size)) = first_reg
        && out.uart0.is_none()
    {
        out.uart0 = Some(MmioRegion::live(base, size));
    }

    if let (Some(w), Some(h)) = (fb_w, fb_h)
        && let Some((base, size)) = first_reg.or_else(|| vram_range.map(|v| (v.base, v.size)))
    {
        let depth = fb_depth.unwrap_or(32) as u8;
        let bpp = if depth == 16 { 2u32 } else { 4u32 };
        let stride_bytes = fb_stride.unwrap_or(w.saturating_mul(bpp));
        out.simple_fb = Some(DcpSimpleFbDescriptor {
            phys_base: base,
            size_bytes: size.max((stride_bytes as u64).saturating_mul(h as u64)),
            width: w,
            height: h,
            stride_bytes,
            stride_pixels: stride_bytes / bpp,
            format: if depth == 16 {
                PixelFormat::Bitmask
            } else {
                PixelFormat::Bgr888
            },
            depth_bits: depth,
        });
    }

    for _ in 0..n_children {
        parse_node(adt, cursor, depth + 1, child_ac, child_sc, out)?;
    }
    Ok(())
}

fn parse_first_reg(reg: &[u8], ac: u32, sc: u32) -> Option<(u64, u64)> {
    let mut found = None;
    parse_all_regs(reg, ac, sc, |b, s| {
        if found.is_none() {
            found = Some((b, s));
        }
    });
    found
}

fn parse_all_regs<F: FnMut(u64, u64)>(reg: &[u8], ac: u32, sc: u32, mut f: F) {
    if ac == 0 || ac > 2 || sc > 2 {
        return;
    }
    let ab = (ac as usize) * 4;
    let sb = (sc as usize) * 4;
    let stride = ab + sb;
    let mut off = 0usize;
    while off + stride <= reg.len() {
        let base = read_le_cells(&reg[off..off + ab], ac);
        let size = if sc == 0 {
            0
        } else {
            read_le_cells(&reg[off + ab..off + stride], sc)
        };
        f(base, size);
        off += stride;
    }
}

fn read_le_cells(b: &[u8], cells: u32) -> u64 {
    match cells {
        1 if b.len() >= 4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
        2 if b.len() >= 8 => u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        _ => 0,
    }
}

fn compat_contains(compat: &[u8], needle: &[u8]) -> bool {
    !compat.is_empty() && !needle.is_empty() && compat.windows(needle.len()).any(|w| w == needle)
}

fn trim_nuls(mut b: &[u8]) -> &[u8] {
    while let Some(&0) = b.last() {
        b = &b[..b.len() - 1];
    }
    b
}

fn read_le_u32(b: &[u8], off: usize) -> Result<u32, AdtError> {
    let slice = b.get(off..off + 4).ok_or(AdtError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_le_u32_slice(b: &[u8]) -> Option<u32> {
    (b.len() >= 4).then(|| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_le_u64_slice(b: &[u8]) -> Option<u64> {
    if b.len() >= 8 {
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    } else if b.len() >= 4 {
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
    } else {
        None
    }
}
