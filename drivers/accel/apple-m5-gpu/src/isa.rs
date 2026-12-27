//! Apple M5 Max Native GPU ISA & AGX CDM (Compute Data Master) Command Stream ABI (`apple-m5-max-gpu`).
//!
//! Provides both:
//! - Hardware AGX CDM (Compute Data Master) command-stream headers (`AgxCdmHeader`),
//!   Unified Shader Core pipeline descriptors (`AgxUscShaderDescriptor`), and complete
//!   128-byte `AgxCdmCommandStream` blocks
//! - Backward-compatible 64-byte `AppleM5DispatchPacket` & `M5ShaderHeader` submitted by `runtime/loom-rt`.

use core::mem::size_of;

/// Magic header for native precompiled M5 Max GPU ISA shader binaries emitted by Loom.
pub const M5_SHADER_MAGIC: [u8; 4] = *b"AM5G";
pub const M5_SIMDGROUP_WIDTH: u16 = 32;

// Apple AGX CDM (Compute Data Master) control-stream block opcodes (G13..G17).
pub const CDM_OP_COMPUTE_LAUNCH: u32 = 0x0000_0001;
pub const CDM_OP_STREAM_LINK: u32 = 0x0000_0004;
pub const CDM_OP_STREAM_TERMINATE: u32 = 0x0000_0005;
pub const CDM_OP_BARRIER: u32 = 0x0000_0006;

/// CDM kernel mode flags: 32-wide SIMDgroup + coherent unified LPDDR5X access.
pub const CDM_MODE_SIMD32_COHERENT: u32 = (1 << 0) | (1 << 4);

/// Hardware 16-byte Apple AGX CDM (Compute Data Master) command-stream header.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgxCdmHeader {
    pub block_type: u32,
    pub kernel_mode: u32,
    pub workgroup_size_packed: u32,
    pub threadgroup_mem_blocks: u32,
}

const _: () = assert!(size_of::<AgxCdmHeader>() == 16);

impl AgxCdmHeader {
    #[inline]
    pub const fn compute_launch(threadgroup_dim: [u16; 3], threadgroup_mem_bytes: u32) -> Self {
        let packed = ((threadgroup_dim[0] as u32) & 0x3FF)
            | (((threadgroup_dim[1] as u32) & 0x3FF) << 10)
            | (((threadgroup_dim[2] as u32) & 0x3FF) << 20);
        Self {
            block_type: CDM_OP_COMPUTE_LAUNCH,
            kernel_mode: CDM_MODE_SIMD32_COHERENT,
            workgroup_size_packed: packed,
            threadgroup_mem_blocks: threadgroup_mem_bytes.div_ceil(256),
        }
    }
}

/// Hardware 32-byte Apple AGX Unified Shader Core (USC) pipeline & shader address descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgxUscShaderDescriptor {
    pub usc_shader_addr: u64,
    pub uniform_buf_addr: u64,
    pub entry_offset: u32,
    pub threadgroup_mem_bytes: u32,
    pub register_count: u16,
    pub simdgroup_size: u16,
    pub flags: u32,
}

const _: () = assert!(size_of::<AgxUscShaderDescriptor>() == 32);

/// Complete 128-byte Apple AGX CDM command stream submitted in GPUVM memory to ASC firmware.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgxCdmCommandStream {
    pub header: AgxCdmHeader,           // 0..16
    pub usc: AgxUscShaderDescriptor,    // 16..48
    pub grid_dim: [u32; 3],             // 48..60
    pub reserved0: u32,                 // 60..64
    pub threadgroup_dim: [u16; 3],      // 64..70
    pub reserved1: u16,                 // 70..72
    pub stamp_iova: u64,                // 72..80
    pub stamp_value: u64,               // 80..88
    pub barrier_op: u32,                // 88..92
    pub terminator_op: u32,             // 92..96
    pub reserved2: [u64; 4],            // 96..128
}

const _: () = assert!(size_of::<AgxCdmCommandStream>() == 128);

impl AgxCdmCommandStream {
    #[allow(clippy::too_many_arguments)]
    pub const fn build_compute_3d(
        usc_shader_iova: u64,
        uniform_buf_iova: u64,
        grid_dim: [u32; 3],
        threadgroup_dim: [u16; 3],
        threadgroup_mem_bytes: u32,
        register_count: u16,
        stamp_iova: u64,
        stamp_value: u64,
    ) -> Self {
        Self {
            header: AgxCdmHeader::compute_launch(threadgroup_dim, threadgroup_mem_bytes),
            usc: AgxUscShaderDescriptor {
                usc_shader_addr: usc_shader_iova,
                uniform_buf_addr: uniform_buf_iova,
                entry_offset: 0,
                threadgroup_mem_bytes,
                register_count,
                simdgroup_size: M5_SIMDGROUP_WIDTH,
                flags: 1,
            },
            grid_dim,
            reserved0: 0,
            threadgroup_dim,
            reserved1: 0,
            stamp_iova,
            stamp_value,
            barrier_op: CDM_OP_BARRIER,
            terminator_op: CDM_OP_STREAM_TERMINATE,
            reserved2: [0; 4],
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.header.block_type == CDM_OP_COMPUTE_LAUNCH
            && self.terminator_op == CDM_OP_STREAM_TERMINATE
            && self.usc.simdgroup_size == M5_SIMDGROUP_WIDTH
            && self.grid_dim[0] > 0
            && self.threadgroup_dim[0] > 0
    }
}

/// Native 64-byte Apple M5 Max Compute Dispatch Descriptor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleM5DispatchPacket {
    pub usc_shader_iova: u64,
    pub uniform_buf_iova: u64,
    pub grid_dim: [u32; 3],
    pub threadgroup_dim: [u16; 3],
    pub simdgroup_size: u16,
    pub threadgroup_mem_bytes: u32,
    pub register_count: u16,
    pub flags: u16,
    pub reserved0: u32,
    pub stamp_iova: u64,
    pub stamp_value: u64,
}

const _: () = assert!(size_of::<AppleM5DispatchPacket>() == 64);

/// Header prefix for compiled `.am5g` M5 Max USC shader objects loaded into GPUVM.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct M5ShaderHeader {
    pub magic: [u8; 4],
    pub isa_version: u16,
    pub register_count: u16,
    pub threadgroup_mem_bytes: u32,
    pub code_bytes: u32,
    pub entry_offset: u32,
    pub flags: u32,
}

impl AppleM5DispatchPacket {
    pub const fn compute_1d(
        usc_shader_iova: u64,
        uniform_buf_iova: u64,
        grid_x: u32,
        threadgroup_x: u16,
        threadgroup_mem_bytes: u32,
        register_count: u16,
    ) -> Self {
        Self {
            usc_shader_iova,
            uniform_buf_iova,
            grid_dim: [grid_x, 1, 1],
            threadgroup_dim: [threadgroup_x, 1, 1],
            simdgroup_size: M5_SIMDGROUP_WIDTH,
            threadgroup_mem_bytes,
            register_count,
            flags: 1, // COMPUTE_1D_COHERENT
            reserved0: 0,
            stamp_iova: 0,
            stamp_value: 0,
        }
    }

    /// Converts this 64-byte dispatch packet into a hardware 128-byte AGX CDM command stream.
    pub const fn to_cdm_stream(&self) -> AgxCdmCommandStream {
        AgxCdmCommandStream::build_compute_3d(
            self.usc_shader_iova,
            self.uniform_buf_iova,
            self.grid_dim,
            self.threadgroup_dim,
            self.threadgroup_mem_bytes,
            self.register_count,
            self.stamp_iova,
            self.stamp_value,
        )
    }
}
