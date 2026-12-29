//! HSA/ROCm AQL packet definitions, Loom fast-path compute kernels, and AMDGCN dispatch executor.

use crate::amdgcn::{AmdgcnExecStats, execute_amdgcn_kernel, parse_hsaco_elf64};
use crate::device::RocjitsuSimHw;
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};

/// HSA AQL packet type: invalid / uninitialized slot.
pub const HSA_PACKET_TYPE_INVALID: u16 = 1;
/// HSA AQL packet type: kernel dispatch (`hsa_kernel_dispatch_packet_t`).
pub const HSA_PACKET_TYPE_KERNEL_DISPATCH: u16 = 2;
/// HSA AQL packet type: barrier-AND synchronization packet.
pub const HSA_PACKET_TYPE_BARRIER_AND: u16 = 3;
/// HSA AQL packet type: agent dispatch packet.
pub const HSA_PACKET_TYPE_AGENT_DISPATCH: u16 = 4;
/// HSA AQL packet type: barrier-OR synchronization packet.
pub const HSA_PACKET_TYPE_BARRIER_OR: u16 = 5;

/// Loom compute opcode: element-wise `out[i] = a[i].wrapping_add(b[i])` on `u32` buffers.
pub const LOOM_OP_VEC_ADD_U32: u32 = 1;
/// Loom compute opcode: fill `count` `u32` pixels in `buf_out_iova` with `scalar0` (RGBA8888).
pub const LOOM_OP_FILL_RGBA: u32 = 2;
/// Loom compute opcode: `f32` SAXPY `out[i] = a[i] * f32::from_bits(scalar0) + b[i]`.
pub const LOOM_OP_SCALE_ADD_F32: u32 = 3;

/// Sentinel threshold: `kernel_object < 0x10000` uses Loom fast-path opcodes;
/// `kernel_object >= 0x10000` mapped in VMO RAM executes real AMDGCN `.hsaco` / GFX11/GFX9 bytecode.
pub const LOOM_FASTPATH_KERNEL_THRESHOLD: u64 = 0x1_0000;
/// Defensive ceiling on simulated AMDGCN work-items per synchronous AQL dispatch.
pub const MAX_SIM_GRID_WORKITEMS: u32 = 4096;
/// Defensive ceiling on Loom fast-path vector elements per dispatch (4 MiB of `u32` elements).
const MAX_LOOM_FASTPATH_COUNT: usize = 1_048_576;
/// Magic header for Loom IR/binary containers (`LBIN`), which are not AMDGCN ISA.
const LOOM_BIN_MAGIC: &[u8; 4] = b"LBIN";

/// Exact 64-byte HSA/ROCm AQL Kernel Dispatch Packet (`hsa_kernel_dispatch_packet_t`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HsaAqlPacket {
    pub header: u16,
    pub setup: u16,
    pub workgroup_size_x: u16,
    pub workgroup_size_y: u16,
    pub workgroup_size_z: u16,
    pub reserved0: u16,
    pub grid_size_x: u32,
    pub grid_size_y: u32,
    pub grid_size_z: u32,
    pub private_segment_size: u32,
    pub group_segment_size: u32,
    pub kernel_object: u64,
    pub kernarg_address: u64,
    pub reserved2: u64,
    pub completion_signal: u64,
}

const _: () = assert!(size_of::<HsaAqlPacket>() == 64);

impl HsaAqlPacket {
    /// Builds a 1D `HSA_PACKET_TYPE_KERNEL_DISPATCH` AQL packet.
    pub const fn kernel_dispatch_1d(
        grid_size_x: u32,
        workgroup_size_x: u16,
        kernel_object: u64,
        kernarg_address: u64,
        completion_signal: u64,
    ) -> Self {
        Self {
            header: HSA_PACKET_TYPE_KERNEL_DISPATCH,
            setup: 1,
            workgroup_size_x,
            workgroup_size_y: 1,
            workgroup_size_z: 1,
            reserved0: 0,
            grid_size_x,
            grid_size_y: 1,
            grid_size_z: 1,
            private_segment_size: 0,
            group_segment_size: 0,
            kernel_object,
            kernarg_address,
            reserved2: 0,
            completion_signal,
        }
    }

    #[inline]
    pub const fn packet_type(&self) -> u16 {
        self.header & 0x00FF
    }
}

/// Loom GPU compute kernel argument block located at `HsaAqlPacket::kernarg_address`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoomKernArgs {
    pub op: u32,
    pub count: u32,
    pub buf_a_iova: u64,
    pub buf_b_iova: u64,
    pub buf_out_iova: u64,
    pub scalar0: u32,
    pub scalar1: u32,
}

/// Executes a mapped 64-byte HSA AQL `KernelDispatch` packet directly against mapped VMO memory.
///
/// When `pkt.kernel_object >= 0x10000` points to a real mapped `.hsaco` ELF64 code object
/// (or raw AMDGCN instruction buffer) in VMO RAM, invokes the real GFX11/GFX9 AMDGCN
/// bytecode interpreter; otherwise falls back to fast-path Loom compute opcodes.
pub(crate) fn execute_aql_packet(hw: &mut RocjitsuSimHw, pkt_va: u64) {
    fence(Ordering::Acquire);
    let pkt = unsafe { core::ptr::read_unaligned(pkt_va as *const HsaAqlPacket) };

    if pkt.packet_type() == HSA_PACKET_TYPE_KERNEL_DISPATCH && pkt.kernarg_address != 0 {
        let mut rejected_kernel_blob = false;
        let mut ran_amdgcn = false;

        if pkt.kernel_object >= LOOM_FASTPATH_KERNEL_THRESHOLD
            && let Some((code_va, code_len)) = hw.resolve_vmo_slice(pkt.kernel_object)
        {
            let raw = unsafe { core::slice::from_raw_parts(code_va as *const u8, code_len) };
            if raw.starts_with(LOOM_BIN_MAGIC) {
                // `LBIN` is a Loom container, never raw AMDGCN ISA: reject cleanly without
                // interpreting header/IR bytes or falling through onto shader uniforms.
                hw.set_last_amdgcn_stats(AmdgcnExecStats::default());
                rejected_kernel_blob = true;
            } else if let Some(hsaco) = parse_hsaco_elf64(raw) {
                let capped_grid = pkt.grid_size_x.clamp(1, MAX_SIM_GRID_WORKITEMS);
                let stats = execute_amdgcn_kernel(
                    hsaco.text_bytes,
                    pkt.kernarg_address,
                    capped_grid,
                    pkt.workgroup_size_x.max(1),
                    hw,
                );
                hw.set_last_amdgcn_stats(stats);
                ran_amdgcn = stats.hit_endpgm && stats.stores_executed > 0;
            } else {
                // Non-`.hsaco` mapped kernel_object blob (e.g. truncated/non-AMDGPU ELF or
                // unknown container): never execute arbitrary header bytes as AMDGCN ISA.
                hw.set_last_amdgcn_stats(AmdgcnExecStats::default());
                rejected_kernel_blob = true;
            }
        }

        if !ran_amdgcn
            && !rejected_kernel_blob
            && let Some(args_va) =
                hw.translate_iova_range(pkt.kernarg_address, size_of::<LoomKernArgs>())
        {
            let args = unsafe { core::ptr::read_unaligned(args_va as *const LoomKernArgs) };
            execute_loom_kernel(hw, &args);
        }
    }

    if pkt.completion_signal != 0 {
        if let Some(sig_va) = hw.translate_iova_range(pkt.completion_signal, size_of::<u64>()) {
            unsafe {
                let sig_ptr = sig_va as *mut u64;
                let cur = if (sig_va as usize) % align_of::<u64>() == 0 {
                    core::ptr::read_volatile(sig_ptr)
                } else {
                    core::ptr::read_unaligned(sig_ptr)
                };
                let next = cur.saturating_sub(1);
                if (sig_va as usize) % align_of::<u64>() == 0 {
                    core::ptr::write_volatile(sig_ptr, next);
                } else {
                    core::ptr::write_unaligned(sig_ptr, next);
                }
            }
        }
    }

    fence(Ordering::Release);
    hw.record_executed_packet();
}

fn execute_loom_kernel(hw: &RocjitsuSimHw, args: &LoomKernArgs) {
    let count = (args.count as usize).min(MAX_LOOM_FASTPATH_COUNT);
    if count == 0 {
        return;
    }
    let Some(byte_len) = count.checked_mul(size_of::<u32>()) else {
        return;
    };

    match args.op {
        LOOM_OP_VEC_ADD_U32 => {
            let (Some(a_va), Some(b_va), Some(out_va)) = (
                hw.translate_iova_range(args.buf_a_iova, byte_len),
                hw.translate_iova_range(args.buf_b_iova, byte_len),
                hw.translate_iova_range(args.buf_out_iova, byte_len),
            ) else {
                return;
            };
            let a_ptr = a_va as *const u32;
            let b_ptr = b_va as *const u32;
            let out_ptr = out_va as *mut u32;
            for i in 0..count {
                unsafe {
                    let av = core::ptr::read_unaligned(a_ptr.add(i));
                    let bv = core::ptr::read_unaligned(b_ptr.add(i));
                    core::ptr::write_unaligned(out_ptr.add(i), av.wrapping_add(bv));
                }
            }
        }
        LOOM_OP_FILL_RGBA => {
            let Some(out_va) = hw.translate_iova_range(args.buf_out_iova, byte_len) else {
                return;
            };
            let out_ptr = out_va as *mut u32;
            let rgba = args.scalar0;
            for i in 0..count {
                unsafe {
                    core::ptr::write_unaligned(out_ptr.add(i), rgba);
                }
            }
        }
        LOOM_OP_SCALE_ADD_F32 => {
            let (Some(a_va), Some(b_va), Some(out_va)) = (
                hw.translate_iova_range(args.buf_a_iova, byte_len),
                hw.translate_iova_range(args.buf_b_iova, byte_len),
                hw.translate_iova_range(args.buf_out_iova, byte_len),
            ) else {
                return;
            };
            let a_ptr = a_va as *const u32;
            let b_ptr = b_va as *const u32;
            let out_ptr = out_va as *mut u32;
            let scale = f32::from_bits(args.scalar0);
            for i in 0..count {
                unsafe {
                    let av = f32::from_bits(core::ptr::read_unaligned(a_ptr.add(i)));
                    let bv = f32::from_bits(core::ptr::read_unaligned(b_ptr.add(i)));
                    let res = av * scale + bv;
                    core::ptr::write_unaligned(out_ptr.add(i), res.to_bits());
                }
            }
        }
        _ => {}
    }
}
