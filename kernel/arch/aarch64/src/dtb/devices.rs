//! FDT node matching for `/memory@*`, `simple-framebuffer`, and Qualcomm/SoC MMIO peripherals.

use runtime_abi::PixelFormat;

use super::parse::NodeFrame;
use super::types::{DtbMemoryRegion, MmioRegion, ParsedDeviceTree, PeripheralKind, SimpleFramebuffer};

pub(super) fn commit_node(
    node: &mut NodeFrame<'_>,
    node_depth: usize,
    out: &mut ParsedDeviceTree,
) {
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

pub(super) fn parse_be_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() >= 4 {
        Some(read_be_u32(bytes, 0))
    } else {
        None
    }
}

pub(super) fn parse_be_u32_or_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.len() >= 8 {
        Some(((read_be_u32(bytes, 0) as u64) << 32) | (read_be_u32(bytes, 4) as u64))
    } else if bytes.len() >= 4 {
        Some(read_be_u32(bytes, 0) as u64)
    } else {
        None
    }
}

pub(super) fn trim_trailing_nuls(mut s: &[u8]) -> &[u8] {
    while let Some(&0) = s.last() {
        s = &s[..s.len() - 1];
    }
    s
}

#[inline]
pub(super) fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
