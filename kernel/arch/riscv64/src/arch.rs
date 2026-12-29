#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use kernel_hal::{
    Arch, CpuId, DmaCoherency, HalError, MsiConfig, SyscallHandler, TimerInfo, VirtAddr, VmRegions,
};

use crate::{context, paging, sbi, simd_mem, smp, syscall};

static BOOT_HART_ID: AtomicU32 = AtomicU32::new(0);
static USER_TLS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Records the boot hart ID (passed by OpenSBI in `a0`) in both an atomic fallback and `tp`
/// (when user TLS has not overridden `tp`), so [`Riscv64Arch::cpu_id`] returns the true hart ID.
pub fn set_boot_hart_id(hart_id: u32) {
    BOOT_HART_ID.store(hart_id, Ordering::Release);
    #[cfg(target_arch = "riscv64")]
    if !USER_TLS_ACTIVE.load(Ordering::Acquire) {
        unsafe {
            asm!("mv tp, {}", in(reg) hart_id as u64, options(nomem, nostack));
        }
    }
}

pub(crate) fn mark_user_tls_active(active: bool) {
    USER_TLS_ACTIVE.store(active, Ordering::Release);
}

pub struct Riscv64Arch;

impl Arch for Riscv64Arch {
    const NAME: &'static str = "riscv64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
    const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;

    type PageTable = paging::Riscv64PageTable;
    type Context = context::Riscv64Context;

    fn early_init() {
        // Enable FPU (FS = Initial/Clean = 0b01 << 13 in sstatus) and SUM (bit 18) for S-mode user copies
        #[cfg(target_arch = "riscv64")]
        unsafe {
            let bits: u64 = (1 << 13) | (1 << 18);
            asm!("csrs sstatus, {}", in(reg) bits, options(nomem, nostack));
        }
    }

    fn simd_move_width_bytes() -> usize {
        simd_mem::SIMD_WIDTH_BYTES
    }

    fn simd_move_engine_name() -> &'static str {
        "rv64-64B-block"
    }

    unsafe fn fast_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { simd_mem::fast_copy(dst, src, len) };
    }

    unsafe fn fast_move(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { simd_mem::fast_move(dst, src, len) };
    }

    unsafe fn fast_zero(dst: *mut u8, len: usize) {
        unsafe { simd_mem::fast_zero(dst, len) };
    }

    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0xffff_8000_0000_0000,
            vmalloc_base: 0xffff_c000_0000_0000,
            mmio_base: 0xffff_e000_0000_0000,
            kernel_base: 0xffff_ffff_8000_0000,
        }
    }

    fn active_page_table() -> Self::PageTable {
        paging::Riscv64PageTable::from_active()
    }

    fn clear_lower_half(pt: &mut Self::PageTable) {
        pt.clear_lower_half();
    }

    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
        syscall::install_trap_vector();
        let ticks_per_ms = sbi::init_timer(tick_hz);
        TimerInfo {
            irq_chip_name: "plic+clint",
            timer_name: "sbi-timer",
            tick_hz,
            ticks_per_ms,
        }
    }

    fn init_syscalls(handler: SyscallHandler) {
        syscall::init(handler);
    }

    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { syscall::enter_umode(entry_va, user_sp) }
    }

    fn exit_userspace(exit_code: isize) -> ! {
        syscall::exit_umode(exit_code)
    }

    fn timer_ticks() -> u64 {
        sbi::timer_ticks()
    }

    #[inline]
    fn now_ns() -> u64 {
        sbi::now_ns()
    }

    fn register_timer_hook(hook: fn()) {
        sbi::register_timer_hook(hook);
    }

    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0x2800_0000 | ((target.0 as u64) << 12),
            data: vector as u32,
        }
    }

    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { context::dinoforge_riscv64_switch(old, new) };
    }

    fn cpu_id() -> CpuId {
        #[cfg(target_arch = "riscv64")]
        if !USER_TLS_ACTIVE.load(Ordering::Relaxed) {
            let tp_val: u64;
            unsafe { asm!("mv {}, tp", out(reg) tp_val, options(nomem, nostack)) };
            if tp_val != 0 && tp_val < 4096 {
                return CpuId(tp_val as u32);
            }
        }
        CpuId(BOOT_HART_ID.load(Ordering::Acquire))
    }

    #[inline]
    fn set_user_tls(base: u64) {
        smp::set_user_tls(base);
    }

    #[inline]
    fn get_user_tls() -> u64 {
        smp::get_user_tls()
    }

    fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
        smp::start_secondary_core(core_id, entry_phys)
    }

    fn disable_irqs() {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("csrc sstatus, {}", in(reg) 1u64 << 1, options(nomem, nostack));
        }
    }

    fn enable_irqs() {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("csrs sstatus, {}", in(reg) 1u64 << 1, options(nomem, nostack));
        }
    }

    fn save_and_disable_irqs() -> u64 {
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            let sstatus: u64;
            asm!("csrrci {}, sstatus, 2", out(reg) sstatus, options(nomem, nostack));
            sstatus
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        {
            0
        }
    }

    fn restore_irqs(state: u64) {
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            if (state & (1u64 << 1)) != 0 {
                asm!("csrs sstatus, {}", in(reg) 1u64 << 1, options(nomem, nostack));
            }
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        let _ = state;
    }

    fn halt_once() {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }

    fn halt_loop() -> ! {
        loop {
            Self::disable_irqs();
            Self::halt_once();
        }
    }

    fn spin_hint() {
        core::hint::spin_loop();
    }
}

pub struct Riscv64CoherentDma;

impl DmaCoherency for Riscv64CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}
