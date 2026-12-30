use super::irq_timer::{MsiConfig, TimerInfo};
use crate::addr::{CpuId, HalError};
use crate::crc::crc32c_sw;
use crate::memory::{PageTable, VmRegions};
use runtime_abi::BootInfo;

/// Heterogeneous CPU core microarchitecture classification (`P-core` vs `E-core`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreClass {
    /// Symmetric or non-hybrid core.
    Symmetric = 0,
    /// High-IPC Performance core (P-core).
    Performance = 1,
    /// Power-efficient core (E-core).
    Efficiency = 2,
}

impl CoreClass {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Performance,
            2 => Self::Efficiency,
            _ => Self::Symmetric,
        }
    }
}

/// Hardware PMU cycle + LLC-miss stall telemetry sample (when PMU/vPMU is present).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmuStallSample {
    pub cycles: u64,
    pub llc_misses: u64,
    /// True when the observed LLC-miss rate indicates a memory-stall phase.
    pub llc_stalled: bool,
}

/// Architecture-independent task execution context (GPRs + FPU/SIMD state).
pub trait TaskContext: Sized {
    fn empty() -> Self;
    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self;
    /// Returns `true` if FPU/NEON/AVX state has been dirtied since the last lazy trap reset.
    fn simd_dirty(&self) -> bool {
        true
    }
    /// Marks whether this context's FPU/NEON/AVX register bank must be saved/restored.
    fn set_simd_dirty(&mut self, _dirty: bool) {}
}

pub type SyscallHandler = extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> isize;

/// Zero-cost static-dispatch ISA boundary. Only one implementation is compiled per machine.
pub trait Arch {
    const NAME: &'static str;
    /// Compile-time base page size (4096 on x86_64/riscv64/generic aarch64, 16384 on Apple Silicon).
    const PAGE_SIZE: usize;
    const CACHE_LINE: usize;
    /// Minimum alignment (64B) for AVX-512 / 4xNEON / RVV-512 widest-vector & DMA buffers.
    const VECTOR_ALIGN: usize = 64;
    const HHDM_OFFSET: u64;
    const KERNEL_BASE: u64;
    /// ABI stack pointer offset on Ring-3/EL0/U-mode entry (`8` for SysV x86_64, `0` for AArch64/RISC-V).
    const USER_STACK_ENTRY_OFFSET: u64 = 0;

    type PageTable: PageTable;
    type Context: TaskContext;

    /// Hardware-accelerated CRC32C (SSE4.2 on x86_64, ARMv8 CRC32CX on aarch64, bitwise default).
    fn crc32c(data: &[u8]) -> u32 {
        crc32c_sw(data)
    }

    /// Active widest SIMD memory move width in bytes (`64` = AVX-512 / 4xNEON, `32` = AVX2, `16` = SSE2).
    fn simd_move_width_bytes() -> usize {
        8
    }

    /// Human-readable name of the active widest SIMD memory engine (e.g. `"avx512-64B"`, `"neon-64B-4xq"`).
    fn simd_move_engine_name() -> &'static str {
        "scalar-8B"
    }

    /// Widest-width hardware vectorized non-overlapping copy (defaults to max CPU vector width).
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes and non-overlapping.
    unsafe fn fast_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
    }

    /// Widest-width hardware vectorized overlapping move (defaults to max CPU vector width).
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes.
    unsafe fn fast_move(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { core::ptr::copy(src, dst, len) };
    }

    /// Widest-width hardware vectorized zero-fill (defaults to max CPU vector width).
    /// # Safety
    /// `dst` must be valid for `len` writable bytes.
    unsafe fn fast_zero(dst: *mut u8, len: usize) {
        unsafe { core::ptr::write_bytes(dst, 0, len) };
    }

    /// Widest-width non-temporal streaming copy (`vmovntdq` / `stnp`) for DMA & framebuffer staging.
    /// Avoids polluting L1/L2 CPU caches during large memory transfers.
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes and non-overlapping.
    unsafe fn fast_stream_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { Self::fast_copy(dst, src, len) };
    }

    /// Checks whether a 4 KiB page (`4096` bytes) is entirely zero using the widest SIMD path.
    fn simd_is_zero_4k(page: &[u8; 4096]) -> bool {
        let ptr = page.as_ptr();
        let mut offset = 0usize;
        while offset < 4096 {
            let acc = unsafe {
                let p = ptr.add(offset) as *const u64;
                p.read_unaligned()
                    | p.add(1).read_unaligned()
                    | p.add(2).read_unaligned()
                    | p.add(3).read_unaligned()
                    | p.add(4).read_unaligned()
                    | p.add(5).read_unaligned()
                    | p.add(6).read_unaligned()
                    | p.add(7).read_unaligned()
            };
            if acc != 0 {
                return false;
            }
            offset += 64;
        }
        true
    }

    /// Returns the common prefix length between `a` and `b` up to `max_len` bytes using SIMD/SWAR.
    /// # Safety
    /// Both `a` and `b` must be valid for reads of at least `max_len` bytes.
    unsafe fn simd_common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
        let mut i = 0usize;
        while i + 8 <= max_len {
            let va = u64::from_le(unsafe { core::ptr::read_unaligned(a.add(i) as *const u64) });
            let vb = u64::from_le(unsafe { core::ptr::read_unaligned(b.add(i) as *const u64) });
            let diff = va ^ vb;
            if diff != 0 {
                return i + ((diff.trailing_zeros() as usize) >> 3);
            }
            i += 8;
        }
        while i < max_len {
            if unsafe { *a.add(i) != *b.add(i) } {
                return i;
            }
            i += 1;
        }
        max_len
    }

    /// Fast LZ4 overlapping match copy (`dst - offset .. dst - offset + len` -> `dst .. dst + len`).
    /// # Safety
    /// `dst - offset` through `dst + len` must lie inside a single valid writable buffer, and `offset >= 1`.
    unsafe fn simd_copy_match(mut dst: *mut u8, offset: usize, mut len: usize) {
        if offset == 1 {
            let byte = unsafe { *dst.sub(1) };
            unsafe { core::ptr::write_bytes(dst, byte, len) };
            return;
        }
        if offset == 2 {
            let pat16 =
                u16::from_le(unsafe { core::ptr::read_unaligned(dst.sub(2) as *const u16) }) as u64;
            let pat64 = u64::to_le(pat16 * 0x0001_0001_0001_0001);
            while len >= 8 {
                unsafe { core::ptr::write_unaligned(dst as *mut u64, pat64) };
                dst = unsafe { dst.add(8) };
                len -= 8;
            }
            for _ in 0..len {
                unsafe {
                    *dst = *dst.sub(2);
                    dst = dst.add(1);
                }
            }
            return;
        }
        if offset == 4 {
            let pat32 =
                u32::from_le(unsafe { core::ptr::read_unaligned(dst.sub(4) as *const u32) }) as u64;
            let pat64 = u64::to_le(pat32 | (pat32 << 32));
            while len >= 8 {
                unsafe { core::ptr::write_unaligned(dst as *mut u64, pat64) };
                dst = unsafe { dst.add(8) };
                len -= 8;
            }
            for _ in 0..len {
                unsafe {
                    *dst = *dst.sub(4);
                    dst = dst.add(1);
                }
            }
            return;
        }
        let orig_src = unsafe { dst.sub(offset) };
        let mut cur_off = offset;
        while cur_off < 8 && len > 0 {
            let chunk = len.min(cur_off);
            unsafe { core::ptr::copy_nonoverlapping(orig_src, dst, chunk) };
            dst = unsafe { dst.add(chunk) };
            len -= chunk;
            cur_off += chunk;
        }
        let mut src = orig_src;
        while len >= 8 {
            let v = unsafe { core::ptr::read_unaligned(src as *const u64) };
            unsafe { core::ptr::write_unaligned(dst as *mut u64, v) };
            src = unsafe { src.add(8) };
            dst = unsafe { dst.add(8) };
            len -= 8;
        }
        while len > 0 {
            unsafe {
                *dst = *src;
                dst = dst.add(1);
                src = src.add(1);
            }
            len -= 1;
        }
    }

    /// Arch-specific early setup (enables SIMD/XSAVE/FP state before general kernel execution).
    fn early_init();
    fn vm_regions() -> VmRegions;
    fn active_page_table() -> Self::PageTable;
    fn clear_lower_half(pt: &mut Self::PageTable);
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo;
    fn init_syscalls(handler: SyscallHandler);
    /// Arms an optional platform boot monitor after BootInfo has been validated.
    fn arm_boot_recovery(_machine_id: &str, _boot_info: &BootInfo) {}
    /// Called only after the initial user process entered EL0 and issued a real syscall.
    fn acknowledge_init_el0_syscall() {}
    /// # Safety
    /// `entry_va` and `user_sp` must be mapped user-accessible in the active page table.
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize;
    fn exit_userspace(exit_code: isize) -> !;
    fn timer_ticks() -> u64;
    /// Sub-tick monotonic clock in nanoseconds (default derives from `timer_ticks * 10 ms`).
    #[inline]
    fn now_ns() -> u64 {
        Self::timer_ticks().saturating_mul(10_000_000)
    }
    /// Arms a one-shot sub-tick preemption interrupt `delta_ns` from now when supported.
    #[inline]
    fn arm_subtick_timer_ns(_delta_ns: u64) {}
    /// Registers an optional preemption/scheduler callback invoked on every hardware timer tick.
    fn register_timer_hook(_hook: fn()) {}
    /// Registers an optional scheduler callback invoked on cross-CPU reschedule IPIs (`SGI_RESCHED` / `VECTOR_RESCHED_IPI`).
    fn register_resched_hook(_hook: fn()) {}
    /// Broadcasts a cross-CPU TLB shootdown IPI (defaults to local TLB flush on UP / unsupported targets).
    fn flush_tlb_shootdown_ipi() {
        Self::PageTable::flush_all_local();
    }
    /// Flushes instruction cache lines covering `[va, va + len)` after executable code updates
    /// (required on AArch64/RISC-V when toggling W->X via `VmoProtect` / JIT emission).
    fn flush_icache_range(_va: u64, _len: usize) {}
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig;
    /// Unmasks a platform external IRQ/SPI line (e.g. GICv3 SPI `32..1020` for PCIe INTx fallback).
    fn enable_external_irq(_irq: u32) {}
    /// Broadcasts a lightweight reschedule IPI/SGI to wake other CPUs sleeping in `halt_once`.
    fn send_resched_ipi() {}
    /// # Safety
    /// Both `old` and `new` must point to valid, aligned `Self::Context` instances with valid stacks.
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context);
    /// Returns `true` if this ISA supports lazy hardware FPU/NEON/AVX trapping (`CR0.TS` / `CPACR_EL1.FPEN`).
    fn simd_lazy_trapping_supported() -> bool {
        false
    }
    /// Arms hardware lazy SIMD trap (`CR0.TS = 1` on x86_64, `CPACR_EL1.FPEN = 0b01` on AArch64)
    /// so user FPU/NEON/AVX usage faults lazily and clean threads skip SIMD bank save/restore.
    fn arm_lazy_simd_trap() {}
    /// Disarms hardware lazy SIMD trap (`clts` on x86_64, `CPACR_EL1.FPEN = 0b11` on AArch64).
    fn disarm_lazy_simd_trap() {}
    /// Returns `true` if the hardware lazy SIMD trap is currently armed on this CPU.
    fn is_lazy_simd_trap_armed() -> bool {
        false
    }
    /// Saves the active hardware FPU/NEON/AVX register bank into `ctx`.
    /// # Safety
    /// `ctx` must point to a valid, aligned `Self::Context`.
    unsafe fn save_simd_state(_ctx: *mut Self::Context) {}
    /// Restores the hardware FPU/NEON/AVX register bank from `ctx`.
    /// # Safety
    /// `ctx` must point to a valid, aligned `Self::Context`.
    unsafe fn restore_simd_state(_ctx: *const Self::Context) {}
    /// Minimal-frame context switch skipping unnecessary FPU/NEON/AVX save/restore when
    /// `old_simd_dirty == false` / `new_simd_dirty == false`.
    /// # Safety
    /// Both `old` and `new` must point to valid, aligned `Self::Context` instances with valid stacks.
    unsafe fn switch_context_lazy(
        old: *mut Self::Context,
        new: *const Self::Context,
        _old_simd_dirty: bool,
        _new_simd_dirty: bool,
    ) {
        unsafe { Self::switch_context(old, new) };
    }
    fn cpu_id() -> CpuId;
    /// Returns the heterogeneous core class (`Performance`, `Efficiency`, or `Symmetric`) for `cpu`.
    fn core_class(_cpu: CpuId) -> CoreClass {
        CoreClass::Symmetric
    }
    /// Returns `true` if a hardware/virtual PMU with LLC-miss counting is available on this CPU.
    fn pmu_supported() -> bool {
        false
    }
    /// Reads hardware PMU cycle & LLC-miss stall telemetry, or `None` if vPMU/PMU is absent/disabled.
    fn read_pmu_llc_stall() -> Option<PmuStallSample> {
        None
    }
    /// Sets the hardware user-mode Thread-Local Storage base (`IA32_FS_BASE` / `TPIDR_EL0` / `tp`).
    fn set_user_tls(_base: u64) {}
    /// Reads the hardware user-mode Thread-Local Storage base (`IA32_FS_BASE` / `TPIDR_EL0` / `tp`).
    fn get_user_tls() -> u64 {
        0
    }
    /// Brings up a secondary CPU core / hart at the given physical entry address.
    fn start_secondary_core(_core_id: CpuId, _entry_phys: u64) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn disable_irqs();
    fn enable_irqs();
    /// Saves current local CPU interrupt-enable state and masks IRQs, returning an opaque token
    /// for [`Self::restore_irqs`].
    #[inline]
    fn save_and_disable_irqs() -> u64 {
        0
    }
    /// Restores local CPU interrupt-enable state from a token returned by [`Self::save_and_disable_irqs`].
    #[inline]
    fn restore_irqs(_state: u64) {}
    fn halt_once();
    fn halt_loop() -> !;
    fn spin_hint();
}
