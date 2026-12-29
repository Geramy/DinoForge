use crate::mm::frame::BitmapFrameAllocator;
use crate::mm::heap::KERNEL_HEAP;
use core::fmt::Write;
use kernel_hal::{Arch, FrameAllocator, PlatformConsole, PlatformDevices};
use runtime_abi::BootInfo;

/// Computes the target kernel heap size in bytes from total usable physical RAM:
/// - `>= 2 GiB` usable RAM -> `>= 128 MiB`
/// - `>= 512 MiB` usable RAM -> `>= 64 MiB`
/// - Smaller VMs / host test arenas -> proportional (`usable / 8`, clamped to page alignment)
pub fn compute_kernel_heap_bytes(usable_bytes: u64, page_size: usize) -> usize {
    let ps = page_size.max(4096) as u64;
    let target = if usable_bytes >= 2 * 1024 * 1024 * 1024 {
        128 * 1024 * 1024
    } else if usable_bytes >= 512 * 1024 * 1024 {
        64 * 1024 * 1024
    } else if usable_bytes >= 16 * 1024 * 1024 {
        (usable_bytes / 8).clamp(2 * 1024 * 1024, 32 * 1024 * 1024)
    } else {
        (usable_bytes / 4).max(ps)
    };
    let capped = target.min(usable_bytes / 2).max(ps);
    ((capped / ps) * ps) as usize
}

pub(super) fn init_scaled_kernel_heap<A: Arch>(
    boot_info: &BootInfo,
    frame_alloc: &mut BitmapFrameAllocator,
    usable_bytes: u64,
) {
    let target_bytes = compute_kernel_heap_bytes(usable_bytes, A::PAGE_SIZE);
    let target_frames = target_bytes / A::PAGE_SIZE;
    if let Some(heap_phys) = frame_alloc.alloc_contiguous(target_frames) {
        unsafe {
            KERNEL_HEAP.init(
                (boot_info.hhdm_offset + heap_phys.as_u64()) as usize,
                target_bytes,
            );
        }
        return;
    }

    // Fragmented memory fallback: grow KERNEL_HEAP across multiple smaller contiguous arenas.
    let mut initialized = false;
    let mut remaining = target_bytes;
    let mut chunk_bytes = (16 * 1024 * 1024).min(target_bytes).max(A::PAGE_SIZE);
    while remaining >= A::PAGE_SIZE && chunk_bytes >= A::PAGE_SIZE {
        let frames = (chunk_bytes / A::PAGE_SIZE).min(remaining / A::PAGE_SIZE);
        if frames == 0 {
            break;
        }
        if let Some(phys) = frame_alloc.alloc_contiguous(frames) {
            let bytes = frames * A::PAGE_SIZE;
            let va = (boot_info.hhdm_offset + phys.as_u64()) as usize;
            unsafe {
                if !initialized {
                    KERNEL_HEAP.init(va, bytes);
                    initialized = true;
                } else {
                    KERNEL_HEAP.grow(va, bytes);
                }
            }
            remaining = remaining.saturating_sub(bytes);
        } else {
            chunk_bytes /= 2;
        }
    }
}

pub(super) fn verify_simd_memory_engine<A: Arch, P: PlatformDevices>(
    devices: &mut P,
    frame_alloc: &BitmapFrameAllocator,
    usable_mib: u64,
) {
    // Live widest-SIMD memory engine + 64-byte alignment verification
    let mut src_vec = alloc::vec![0u8; 4096];
    let mut dst_vec = alloc::vec![0u8; 4096];
    let aligned64 =
        ((src_vec.as_ptr() as usize) & 63) == 0 && ((dst_vec.as_ptr() as usize) & 63) == 0;
    for (i, b) in src_vec.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37)) ^ 0xA5) as u8;
    }
    unsafe {
        A::fast_copy(dst_vec.as_mut_ptr(), src_vec.as_ptr(), 4096);
    }
    let copy_ok = dst_vec == src_vec;
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
    }
    let zero_ok = dst_vec.iter().all(|&b| b == 0);
    unsafe {
        A::fast_stream_copy(dst_vec.as_mut_ptr(), src_vec.as_ptr(), 4096);
    }
    let stream_ok = dst_vec == src_vec;
    // Overlapping upward move + unaligned smart prologue-align copy & stream test!
    unsafe {
        A::fast_move(dst_vec.as_mut_ptr().add(64), dst_vec.as_ptr(), 2048);
    }
    let move_ok = dst_vec[64..2112] == src_vec[0..2048];
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
        A::fast_copy(dst_vec.as_mut_ptr().add(7), src_vec.as_ptr().add(13), 3001);
    }
    let unaligned_ok = dst_vec[7..3008] == src_vec[13..3014];
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
        A::fast_stream_copy(dst_vec.as_mut_ptr().add(11), src_vec.as_ptr().add(5), 2500);
    }
    let unaligned_stream_ok = dst_vec[11..2511] == src_vec[5..2505];

    let mut con = PlatformConsole(devices);
    let (_, heap_total) = KERNEL_HEAP.stats();
    let _ = writeln!(
        con,
        "[mm]       usable={}MiB free_frames={} ({}B/frame) heap={}KiB",
        usable_mib,
        frame_alloc.free_frames(),
        frame_alloc.page_size(),
        heap_total / 1024
    );
    let _ = writeln!(
        con,
        "[simd-mem] engine={} width={}B tiered_align=(<256B:16B,>=256B:64B) bulk64={} copy={} move={} zero={} stream={} unaligned_smart={}",
        A::simd_move_engine_name(),
        A::simd_move_width_bytes(),
        aligned64,
        copy_ok,
        move_ok,
        zero_ok,
        stream_ok,
        unaligned_ok && unaligned_stream_ok
    );
}
