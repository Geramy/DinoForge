//! Node-matching and `reg`/`simple-framebuffer` decoding helpers for `sbi_riscv64/src/fdt.rs`.

use runtime_abi::{FramebufferInfo, PixelFormat};

use crate::fdt::{
    FdtError, FdtRange, MAX_MEMORY_REGIONS, MAX_RESERVED_REGIONS, RiscvDeviceTree,
};
use crate::mmio::MmioRegion;

#[derive(Clone, Copy)]
pub(crate) struct NodeFrame<'a> {
    pub name: &'a str,
    pub child_ac: u32,
    pub child_sc: u32,
    pub my_ac: u32,
    pub my_sc: u32,
    pub compat: &'a [u8],
    pub dev_type: &'a [u8],
    pub reg: &'a [u8],
    pub reg_shift: Option<u32>,
    pub fb_w: Option<u32>,
    pub fb_h: Option<u32>,
    pub fb_stride: Option<u32>,
    pub fb_fmt: &'a [u8],
    pub in_reserved: bool,
    pub committed: bool,
}

impl<'a> NodeFrame<'a> {
    pub const fn empty() -> Self {
        Self {
            name: "",
            child_ac: 2,
            child_sc: 2,
            my_ac: 2,
            my_sc: 2,
            compat: &[],
            dev_type: &[],
            reg: &[],
            reg_shift: None,
            fb_w: None,
            fb_h: None,
            fb_stride: None,
            fb_fmt: &[],
            in_reserved: false,
            committed: false,
        }
    }
}

pub(crate) fn commit_node(
    node: &mut NodeFrame<'_>,
    depth: usize,
    hhdm_offset: u64,
    out: &mut RiscvDeviceTree,
) {
    if node.committed {
        return;
    }
    node.committed = true;

    if trim_nuls(node.dev_type) == b"cpu" {
        out.cpu_count += 1;
    }
    if node.in_reserved && !node.reg.is_empty() {
        parse_reg_pairs(node.reg, node.my_ac, node.my_sc, |base, size| {
            if size > 0 && out.reserved_count < MAX_RESERVED_REGIONS {
                out.reserved_regions[out.reserved_count] = FdtRange { base, size };
                out.reserved_count += 1;
            }
        });
    }
    let is_mem = (depth == 1 && (node.name == "memory" || node.name.starts_with("memory@")))
        || trim_nuls(node.dev_type) == b"memory";
    if is_mem && !node.reg.is_empty() {
        parse_reg_pairs(node.reg, node.my_ac, node.my_sc, |base, size| {
            if size > 0 && out.memory_count < MAX_MEMORY_REGIONS {
                out.memory_regions[out.memory_count] = FdtRange { base, size };
                out.memory_count += 1;
            }
        });
    }
    if out.uart.is_none()
        && (compat_has(node.compat, "ns16550a")
            || compat_has(node.compat, "ns16550")
            || compat_has(node.compat, "snps,dw-apb-uart"))
    {
        parse_reg_pairs(node.reg, node.my_ac, node.my_sc, |base, size| {
            if out.uart.is_none() {
                out.uart = Some(MmioRegion::live(base, size));
                out.uart_reg_shift = node.reg_shift.unwrap_or(0) as u8;
            }
        });
    }
    if out.plic.is_none()
        && (compat_has(node.compat, "riscv,plic0") || compat_has(node.compat, "sifive,plic-1.0.0"))
    {
        parse_reg_pairs(node.reg, node.my_ac, node.my_sc, |base, size| {
            if out.plic.is_none() {
                out.plic = Some(MmioRegion::live(base, size));
            }
        });
    }
    if out.framebuffer.is_none() && compat_has(node.compat, "simple-framebuffer") {
        let mut reg_first = None;
        parse_reg_pairs(node.reg, node.my_ac, node.my_sc, |b, s| {
            if reg_first.is_none() {
                reg_first = Some((b, s));
            }
        });
        if let (Some((phys_base, size_bytes)), Some(width), Some(height)) =
            (reg_first, node.fb_w, node.fb_h)
        {
            let stride_bytes = node.fb_stride.unwrap_or(width.saturating_mul(4));
            let fmt = if trim_nuls(node.fb_fmt).eq_ignore_ascii_case(b"a8b8g8r8") {
                PixelFormat::Rgb888
            } else {
                PixelFormat::Bgr888
            };
            out.framebuffer = Some(FramebufferInfo {
                phys_base,
                virt_base: hhdm_offset.saturating_add(phys_base),
                size_bytes,
                width,
                height,
                stride_pixels: stride_bytes / 4,
                pixel_format: fmt,
            });
        }
    }
}

fn compat_has(compat: &[u8], target: &str) -> bool {
    compat
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .any(|s| s == target.as_bytes())
}

fn parse_reg_pairs<F: FnMut(u64, u64)>(reg: &[u8], ac: u32, sc: u32, mut f: F) {
    if ac == 0 || ac > 2 || sc > 2 {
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
        f(base, size);
        off += stride;
    }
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
