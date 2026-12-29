//! Node-matching and `reg`/`simple-framebuffer` decoding helpers for `fdt.rs`.

use runtime_abi::PixelFormat;

use crate::fdt::{
    AblDeviceTree, FdtError, FdtRange, MAX_MEMORY_REGIONS, MAX_RESERVED_REGIONS, SimpleFbDescriptor,
};
use crate::mmio::{AndroidUartKind, MmioRegion};

#[derive(Clone, Copy)]
pub(crate) struct NodeFrame<'a> {
    pub name: &'a str,
    pub child_addr_cells: u32,
    pub child_size_cells: u32,
    pub my_addr_cells: u32,
    pub my_size_cells: u32,
    pub compatible: &'a [u8],
    pub device_type: &'a [u8],
    pub reg: &'a [u8],
    pub fb_width: Option<u32>,
    pub fb_height: Option<u32>,
    pub fb_stride: Option<u32>,
    pub fb_format: &'a [u8],
    pub in_reserved_mem: bool,
    pub committed: bool,
}

impl<'a> NodeFrame<'a> {
    pub const fn empty() -> Self {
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
            in_reserved_mem: false,
            committed: false,
        }
    }
}

pub(crate) fn commit_node(node: &mut NodeFrame<'_>, depth: usize, out: &mut AblDeviceTree) {
    if node.committed {
        return;
    }
    node.committed = true;

    if node.in_reserved_mem && !node.reg.is_empty() {
        parse_reg_pairs(node.reg, node.my_addr_cells, node.my_size_cells, |base, size| {
            if size > 0 && out.reserved_count < MAX_RESERVED_REGIONS {
                out.reserved_regions[out.reserved_count] = FdtRange { base, size };
                out.reserved_count += 1;
            }
        });
    }

    let is_mem = (depth == 1 && (node.name == "memory" || node.name.starts_with("memory@")))
        || trim_nuls(node.device_type) == b"memory";
    if is_mem && !node.reg.is_empty() {
        parse_reg_pairs(node.reg, node.my_addr_cells, node.my_size_cells, |base, size| {
            if size > 0 && out.memory_count < MAX_MEMORY_REGIONS {
                out.memory_regions[out.memory_count] = FdtRange { base, size };
                out.memory_count += 1;
            }
        });
    }

    if compat_has(node.compatible, "simple-framebuffer") {
        let mut reg_first = None;
        parse_reg_pairs(node.reg, node.my_addr_cells, node.my_size_cells, |base, size| {
            if reg_first.is_none() {
                reg_first = Some((base, size));
            }
        });
        if let (Some((phys_base, size_bytes)), Some(width), Some(height)) =
            (reg_first, node.fb_width, node.fb_height)
        {
            let format = parse_fb_format(node.fb_format);
            let bpp = if trim_nuls(node.fb_format).eq_ignore_ascii_case(b"r5g6b5") {
                2u32
            } else {
                4u32
            };
            let stride_bytes = node.fb_stride.unwrap_or(width.saturating_mul(bpp));
            let stride_pixels = if bpp > 0 { stride_bytes / bpp } else { width };
            out.framebuffer = Some(SimpleFbDescriptor {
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

    if out.uart_mmio.is_none() && !node.reg.is_empty() {
        let kind = if compat_has(node.compatible, "arm,pl011") {
            Some(AndroidUartKind::Pl011)
        } else if compat_has(node.compatible, "qcom,geni-debug-uart")
            || compat_has(node.compatible, "qcom,geni-se-uart")
        {
            Some(AndroidUartKind::QcomGeni)
        } else if compat_has(node.compatible, "ns16550a") || compat_has(node.compatible, "ns16550")
        {
            Some(AndroidUartKind::Ns16550)
        } else {
            None
        };
        if let Some(uart_kind) = kind {
            let mut reg_first = None;
            parse_reg_pairs(node.reg, node.my_addr_cells, node.my_size_cells, |base, size| {
                if reg_first.is_none() {
                    reg_first = Some(MmioRegion::live(base, size));
                }
            });
            if let Some(mmio) = reg_first {
                out.uart_mmio = Some(mmio);
                out.uart_kind = uart_kind;
            }
        }
    }
}

fn compat_has(compat: &[u8], target: &str) -> bool {
    compat
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .any(|s| s == target.as_bytes())
}

fn parse_fb_format(raw: &[u8]) -> PixelFormat {
    let Ok(s) = core::str::from_utf8(trim_nuls(raw)) else {
        return PixelFormat::Bgr888;
    };
    if s.eq_ignore_ascii_case("a8r8g8b8")
        || s.eq_ignore_ascii_case("x8r8g8b8")
        || s.eq_ignore_ascii_case("b8g8r8a8")
    {
        PixelFormat::Bgr888
    } else if s.eq_ignore_ascii_case("a8b8g8r8")
        || s.eq_ignore_ascii_case("x8b8g8r8")
        || s.eq_ignore_ascii_case("r8g8b8a8")
    {
        PixelFormat::Rgb888
    } else {
        PixelFormat::Bitmask
    }
}

fn parse_reg_pairs<F: FnMut(u64, u64)>(reg: &[u8], ac: u32, sc: u32, mut on_pair: F) {
    if ac == 0 || addr_oob(ac) || sc > 2 {
        return;
    }
    let ab = (ac as usize) * 4;
    let sb = (sc as usize) * 4;
    let stride = ab + sb;
    let mut off = 0usize;
    while off + stride <= reg.len() {
        let base = read_cells(&reg[off..off + ab], ac);
        let size = if sc == 0 {
            0
        } else {
            read_cells(&reg[off + ab..off + stride], sc)
        };
        on_pair(base, size);
        off += stride;
    }
}

#[inline]
const fn addr_oob(ac: u32) -> bool {
    ac > 2
}

fn read_cells(b: &[u8], cells: u32) -> u64 {
    match cells {
        1 if b.len() >= 4 => read_be_u32(b, 0) as u64,
        2 if b.len() >= 8 => ((read_be_u32(b, 0) as u64) << 32) | (read_be_u32(b, 4) as u64),
        _ => 0,
    }
}

pub(crate) fn parse_be_u32(b: &[u8]) -> Option<u32> {
    (b.len() >= 4).then(|| read_be_u32(b, 0))
}

pub(crate) fn parse_be_u32_or_u64(b: &[u8]) -> Option<u64> {
    if b.len() >= 8 {
        Some(((read_be_u32(b, 0) as u64) << 32) | (read_be_u32(b, 4) as u64))
    } else if b.len() >= 4 {
        Some(read_be_u32(b, 0) as u64)
    } else {
        None
    }
}

pub(crate) fn read_cstr(buf: &[u8], start: usize) -> Result<&[u8], FdtError> {
    if start >= buf.len() {
        return Err(FdtError::MalformedStructure);
    }
    let mut end = start;
    while end < buf.len() {
        if buf[end] == 0 {
            return Ok(&buf[start..end]);
        }
        end += 1;
    }
    Err(FdtError::MalformedStructure)
}

pub(crate) fn trim_nuls(mut b: &[u8]) -> &[u8] {
    while let Some(&0) = b.last() {
        b = &b[..b.len() - 1];
    }
    b
}

#[inline]
pub(crate) fn read_be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
