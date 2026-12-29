//! Apple Device Tree (ADT) output types and `m1n1` / XNU `AppleBootArgs` decoder.

use runtime_abi::{FramebufferInfo, PixelFormat};

use crate::mmio::MmioRegion;

pub const MAX_ADT_DARTS: usize = 16;
pub const MAX_ADT_MEMORY_REGIONS: usize = 16;
pub const MAX_ADT_BOOTARGS_LEN: usize = 608;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdtError {
    NullPointer,
    Truncated,
    MalformedProperty,
    DepthExceeded,
}

/// Video framebuffer descriptor from `m1n1` / iBoot `boot_args` (`boot_video`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleBootVideo {
    pub v_base: u64,
    pub v_display: u64,
    pub v_row_bytes: u64,
    pub v_width: u64,
    pub v_height: u64,
    pub v_depth: u64,
}

impl AppleBootVideo {
    pub const fn empty() -> Self {
        Self {
            v_base: 0,
            v_display: 0,
            v_row_bytes: 0,
            v_width: 0,
            v_height: 0,
            v_depth: 0,
        }
    }

    pub const fn to_simple_fb(&self) -> Option<DcpSimpleFbDescriptor> {
        if self.v_base == 0 || self.v_width == 0 || self.v_height == 0 {
            return None;
        }
        let bpp = if (self.v_depth & 0xFF) == 16 { 2 } else { 4 };
        let stride_bytes = if self.v_row_bytes != 0 {
            self.v_row_bytes as u32
        } else {
            (self.v_width as u32).saturating_mul(bpp)
        };
        let format = match self.v_depth & 0xFF {
            30 | 32 => PixelFormat::Bgr888,
            _ => PixelFormat::Bitmask,
        };
        Some(DcpSimpleFbDescriptor {
            phys_base: self.v_base,
            size_bytes: (stride_bytes as u64).saturating_mul(self.v_height),
            width: self.v_width as u32,
            height: self.v_height as u32,
            stride_bytes,
            stride_pixels: stride_bytes / bpp,
            format,
            depth_bits: (self.v_depth & 0xFF) as u8,
        })
    }
}

/// XNU / `m1n1` `boot_args` structure passed in `x0` on Apple Silicon chainload.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleBootArgs {
    pub revision: u16,
    pub version: u16,
    pub virt_base: u64,
    pub phys_base: u64,
    pub mem_size: u64,
    pub top_of_kernel_data: u64,
    pub video: AppleBootVideo,
    pub machine_type: u32,
    pub _pad: u32,
    pub device_tree_ptr: u64,
    pub device_tree_size: u32,
    pub cmdline: [u8; MAX_ADT_BOOTARGS_LEN],
    pub boot_flags: u64,
    pub mem_size_actual: u64,
}

impl AppleBootArgs {
    pub fn cmdline_str(&self) -> &str {
        let end = self
            .cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.cmdline.len());
        core::str::from_utf8(&self.cmdline[..end]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdtMemoryRange {
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AicDescriptor {
    pub mmio: MmioRegion,
    pub version: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DartDescriptor {
    pub mmio: MmioRegion,
    pub name: [u8; 32],
    pub name_len: usize,
    pub is_t8110_or_newer: bool,
}

impl DartDescriptor {
    pub const fn empty() -> Self {
        Self {
            mmio: MmioRegion::detached(),
            name: [0; 32],
            name_len: 0,
            is_t8110_or_newer: false,
        }
    }

    pub fn node_name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DcpSimpleFbDescriptor {
    pub phys_base: u64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub stride_pixels: u32,
    pub format: PixelFormat,
    pub depth_bits: u8,
}

impl DcpSimpleFbDescriptor {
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
pub struct ParsedAdt {
    pub node_count: usize,
    pub cpu_count: usize,
    pub dram_base: Option<u64>,
    pub dram_size: Option<u64>,
    pub memory_ranges: [AdtMemoryRange; MAX_ADT_MEMORY_REGIONS],
    pub memory_range_count: usize,
    pub boot_args_buf: [u8; MAX_ADT_BOOTARGS_LEN],
    pub boot_args_len: usize,
    pub initrd_range: Option<AdtMemoryRange>,
    pub aic: Option<AicDescriptor>,
    pub darts: [DartDescriptor; MAX_ADT_DARTS],
    pub dart_count: usize,
    pub dcp_mailbox: Option<MmioRegion>,
    pub uart0: Option<MmioRegion>,
    pub simple_fb: Option<DcpSimpleFbDescriptor>,
}

impl ParsedAdt {
    pub const fn empty() -> Self {
        Self {
            node_count: 0,
            cpu_count: 0,
            dram_base: None,
            dram_size: None,
            memory_ranges: [AdtMemoryRange { base: 0, size: 0 }; MAX_ADT_MEMORY_REGIONS],
            memory_range_count: 0,
            boot_args_buf: [0; MAX_ADT_BOOTARGS_LEN],
            boot_args_len: 0,
            initrd_range: None,
            aic: None,
            darts: [DartDescriptor::empty(); MAX_ADT_DARTS],
            dart_count: 0,
            dcp_mailbox: None,
            uart0: None,
            simple_fb: None,
        }
    }

    pub fn boot_args_str(&self) -> &str {
        core::str::from_utf8(&self.boot_args_buf[..self.boot_args_len]).unwrap_or("")
    }

    pub fn darts_slice(&self) -> &[DartDescriptor] {
        &self.darts[..self.dart_count]
    }

    pub fn memory_slice(&self) -> &[AdtMemoryRange] {
        &self.memory_ranges[..self.memory_range_count]
    }
}
