//! `Aarch64Arch` implementation of `kernel_hal::Arch`.

mod helpers;
mod mmio_ops;
mod pmu;
mod recovery;

pub use helpers::decode_ctr_el0_strides;
#[cfg(target_os = "none")]
pub(crate) use helpers::clean_dcache_pou_range;
pub(crate) use helpers::normalize_cpu_sysregs;
pub use mmio_ops::Aarch64CoherentDma;

#[inline]
pub(crate) fn disarm_lazy_simd_trap_current_cpu() {
    helpers::disarm_lazy_simd_trap_impl::<4096>();
}

use core::arch::asm;
use kernel_hal::platform::{CoreClass, PmuStallSample};
use kernel_hal::{Arch, CpuId, HalError, MsiConfig, SyscallHandler, TimerInfo, VmRegions};
use runtime_abi::BootInfo;

use crate::{apple, context, gic, paging, simd_mem, smp, syscall};

/// Parameterized AArch64 arch supporting both standard 4 KiB pages (QEMU `virt` / ARM servers)
/// and 16 KiB base pages (Apple Silicon M-series / M5 Max).
pub struct Aarch64Arch<const PAGE_SIZE_BYTES: usize = 4096>;

impl<const PAGE_SIZE_BYTES: usize> Aarch64Arch<PAGE_SIZE_BYTES> {
    /// Decodes an ARM64 `MIDR_EL1` value into [`CoreClass::Performance`] vs [`CoreClass::Efficiency`].
    #[inline]
    pub const fn midr_to_core_class(midr: u64) -> CoreClass {
        pmu::midr_to_core_class(midr)
    }

    /// Registers AArch64 single-register ISV-safe MMIO read/write hooks into `kernel_hal`.
    pub fn register_isv_mmio_ops() {
        kernel_hal::register_mmio_ops(kernel_hal::MmioOps {
            read8: crate::mmio::mmio_read8,
            write8: crate::mmio::mmio_write8,
            read16: crate::mmio::mmio_read16,
            write16: crate::mmio::mmio_write16,
            read32: crate::mmio::mmio_read32,
            write32: crate::mmio::mmio_write32,
            read64: crate::mmio::mmio_read64,
            write64: crate::mmio::mmio_write64,
        });
    }
}

impl<const PAGE_SIZE_BYTES: usize> Arch for Aarch64Arch<PAGE_SIZE_BYTES> {
    const NAME: &'static str = "aarch64";
    const PAGE_SIZE: usize = PAGE_SIZE_BYTES;
    const CACHE_LINE: usize = if PAGE_SIZE_BYTES == 16384 { 128 } else { 64 };
    const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
    const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;

    type PageTable = paging::Aarch64PageTable<PAGE_SIZE_BYTES>;
    type Context = context::Aarch64Context;

    fn crc32c(data: &[u8]) -> u32 {
        helpers::crc32c_impl(data)
    }

    fn early_init() {
        Self::register_isv_mmio_ops();
        helpers::normalize_cpu_sysregs();
    }

    fn simd_move_width_bytes() -> usize {
        simd_mem::SIMD_WIDTH_BYTES
    }

    fn simd_move_engine_name() -> &'static str {
        if PAGE_SIZE_BYTES == 16384 {
            "apple-neon-64B-4xq"
        } else {
            "neon-64B-4xq"
        }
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

    unsafe fn fast_stream_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { simd_mem::fast_stream_copy(dst, src, len) };
    }

    fn simd_is_zero_4k(page: &[u8; 4096]) -> bool {
        simd_mem::simd_is_zero_4k(page)
    }

    unsafe fn simd_common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
        unsafe { simd_mem::simd_common_prefix_len(a, b, max_len) }
    }

    unsafe fn simd_copy_match(dst: *mut u8, offset: usize, len: usize) {
        unsafe { simd_mem::simd_copy_match(dst, offset, len) };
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
        paging::Aarch64PageTable::<PAGE_SIZE_BYTES>::from_active()
    }

    fn clear_lower_half(pt: &mut Self::PageTable) {
        pt.clear_lower_half();
    }

    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
        // Install VBAR_EL1 vectors BEFORE enabling GICv2/GICv3/Apple AIC + timer IRQs
        syscall::install_vectors();
        let ticks_per_ms = if PAGE_SIZE_BYTES == 16384 {
            apple::init_aic_and_timer(tick_hz)
        } else {
            gic::init_gic_and_timer(tick_hz)
        };
        TimerInfo {
            irq_chip_name: if PAGE_SIZE_BYTES == 16384 {
                "apple-aic"
            } else if gic::is_gicv2() {
                "gicv2"
            } else {
                "gicv3"
            },
            timer_name: "arm-generic-cntv-irq",
            tick_hz,
            ticks_per_ms,
        }
    }

    fn init_syscalls(handler: SyscallHandler) {
        syscall::init(handler);
    }

    fn arm_boot_recovery(machine_id: &str, boot_info: &BootInfo) {
        recovery::arm(machine_id, boot_info);
    }

    fn acknowledge_init_el0_syscall() {
        recovery::acknowledge();
    }

    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { syscall::enter_el0(entry_va, user_sp) }
    }

    fn exit_userspace(exit_code: isize) -> ! {
        syscall::exit_el0(exit_code)
    }

    fn timer_ticks() -> u64 {
        if PAGE_SIZE_BYTES == 16384 && apple::is_aic_active() {
            return apple::aic_timer_ticks();
        }
        if gic::is_active() {
            return gic::irq_ticks();
        }
        let cnt: u64;
        let freq: u64;
        unsafe {
            asm!("mrs {}, cntpct_el0", out(reg) cnt, options(nomem, nostack));
            asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        }
        let ticks_per_10ms = (freq / 100).max(1);
        cnt / ticks_per_10ms
    }

    fn register_timer_hook(hook: fn()) {
        gic::register_timer_hook(hook);
    }

    fn register_resched_hook(hook: fn()) {
        gic::register_resched_hook(hook);
    }

    #[inline]
    fn now_ns() -> u64 {
        #[cfg(target_os = "none")]
        {
            let cnt: u64;
            let freq: u64;
            unsafe {
                asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
                asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
            }
            if freq != 0 {
                return ((cnt as u128).saturating_mul(1_000_000_000) / (freq as u128)) as u64;
            }
        }
        Self::timer_ticks().saturating_mul(10_000_000)
    }

    #[inline]
    fn arm_subtick_timer_ns(delta_ns: u64) {
        gic::arm_subtick_oneshot_ns(delta_ns);
    }

    #[inline]
    fn flush_icache_range(va: u64, len: usize) {
        helpers::flush_icache_range_impl(va, len, Self::CACHE_LINE);
    }

    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
        if gic::is_gicv2() {
            return MsiConfig {
                address: 0,
                data: vector as u32,
            };
        }
        #[cfg(target_os = "none")]
        let addr = if gic::configure_its_msi(target.0, vector) {
            gic::GITS_TRANSLATER_PHYS
        } else {
            0
        };
        #[cfg(not(target_os = "none"))]
        let addr = {
            let _ = target;
            gic::GITS_TRANSLATER_PHYS
        };
        MsiConfig {
            address: addr,
            data: vector as u32,
        }
    }

    fn enable_external_irq(irq: u32) {
        gic::enable_spi(irq);
    }

    fn send_resched_ipi() {
        gic::send_resched_sgi();
    }

    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { context::dinoforge_aarch64_switch(old, new) };
    }

    #[inline]
    fn simd_lazy_trapping_supported() -> bool {
        true
    }

    #[inline]
    fn arm_lazy_simd_trap() {
        helpers::arm_lazy_simd_trap_impl::<PAGE_SIZE_BYTES>();
    }

    #[inline]
    fn disarm_lazy_simd_trap() {
        helpers::disarm_lazy_simd_trap_impl::<PAGE_SIZE_BYTES>();
    }

    #[inline]
    fn is_lazy_simd_trap_armed() -> bool {
        helpers::is_lazy_simd_trap_armed_impl()
    }

    unsafe fn save_simd_state(ctx: *mut Self::Context) {
        if !ctx.is_null() {
            unsafe {
                (*ctx).simd_dirty = 1;
                context::dinoforge_aarch64_save_simd(ctx);
            }
        }
    }

    unsafe fn restore_simd_state(ctx: *const Self::Context) {
        if !ctx.is_null() {
            unsafe { context::dinoforge_aarch64_restore_simd(ctx) };
        }
    }

    unsafe fn switch_context_lazy(
        old: *mut Self::Context,
        new: *const Self::Context,
        old_simd_dirty: bool,
        new_simd_dirty: bool,
    ) {
        unsafe {
            helpers::switch_context_lazy_impl::<PAGE_SIZE_BYTES>(
                old,
                new,
                old_simd_dirty,
                new_simd_dirty,
            );
        }
    }

    fn cpu_id() -> CpuId {
        let mpidr: u64;
        unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
        CpuId((mpidr & 0xFF) as u32)
    }

    fn core_class(cpu: CpuId) -> CoreClass {
        pmu::core_class_impl(cpu)
    }

    fn pmu_supported() -> bool {
        pmu::pmu_supported_impl()
    }

    fn read_pmu_llc_stall() -> Option<PmuStallSample> {
        pmu::read_pmu_llc_stall_impl()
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
        smp::start_secondary_core_ps::<PAGE_SIZE_BYTES>(core_id, entry_phys)
    }

    #[inline(always)]
    fn disable_irqs() {
        unsafe { asm!("msr daifset, #2", options(nomem, nostack)) };
    }

    #[inline(always)]
    fn enable_irqs() {
        unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
    }

    #[inline(always)]
    fn save_and_disable_irqs() -> u64 {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let daif: u64;
            asm!("mrs {}, daif; msr daifset, #2", out(reg) daif, options(nomem, nostack));
            daif
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            0
        }
    }

    #[inline(always)]
    fn restore_irqs(state: u64) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            asm!("msr daif, {}", in(reg) state, options(nomem, nostack));
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = state;
    }

    #[inline(always)]
    fn halt_once() {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let daif: u64;
            asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
            if (daif & (1 << 7)) != 0 {
                asm!("msr daifclr, #2; isb; wfi; msr daif, {}", in(reg) daif, options(nomem, nostack));
            } else {
                asm!("wfi", options(nomem, nostack));
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        core::hint::spin_loop();
    }

    fn halt_loop() -> ! {
        loop {
            Self::disable_irqs();
            #[cfg(target_arch = "aarch64")]
            unsafe {
                asm!("wfi", options(nomem, nostack));
            }
            #[cfg(not(target_arch = "aarch64"))]
            core::hint::spin_loop();
        }
    }

    #[inline(always)]
    fn spin_hint() {
        core::hint::spin_loop();
    }
}
