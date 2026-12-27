use core::arch::asm;
use kernel_hal::{
    Arch, CpuId, DmaCoherency, HalError, MsiConfig, SyscallHandler, TimerInfo, VirtAddr, VmRegions,
};

use crate::{apple, context, gic, paging, simd_mem, smp, syscall};

/// Parameterized AArch64 arch supporting both standard 4 KiB pages (QEMU `virt` / ARM servers)
/// and 16 KiB base pages (Apple Silicon M-series / M5 Max).
pub struct Aarch64Arch<const PAGE_SIZE_BYTES: usize = 4096>;

impl<const PAGE_SIZE_BYTES: usize> Arch for Aarch64Arch<PAGE_SIZE_BYTES> {
    const NAME: &'static str = "aarch64";
    const PAGE_SIZE: usize = PAGE_SIZE_BYTES;
    const CACHE_LINE: usize = if PAGE_SIZE_BYTES == 16384 { 128 } else { 64 };
    const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
    const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;

    type PageTable = paging::Aarch64PageTable<PAGE_SIZE_BYTES>;
    type Context = context::Aarch64Context;

    fn crc32c(data: &[u8]) -> u32 {
        #[cfg(target_feature = "crc")]
        {
            let mut crc: u32 = !0;
            let mut i = 0;
            while i + 8 <= data.len() {
                let chunk = u64::from_le_bytes([
                    data[i],
                    data[i + 1],
                    data[i + 2],
                    data[i + 3],
                    data[i + 4],
                    data[i + 5],
                    data[i + 6],
                    data[i + 7],
                ]);
                unsafe {
                    asm!(
                        "crc32cx {crc:w}, {crc:w}, {chunk:x}",
                        crc = inout(reg) crc,
                        chunk = in(reg) chunk,
                        options(pure, nomem, nostack)
                    );
                }
                i += 8;
            }
            while i < data.len() {
                let byte = data[i] as u32;
                unsafe {
                    asm!(
                        "crc32cb {crc:w}, {crc:w}, {b:w}",
                        crc = inout(reg) crc,
                        b = in(reg) byte,
                        options(pure, nomem, nostack)
                    );
                }
                i += 1;
            }
            !crc
        }
        #[cfg(not(target_feature = "crc"))]
        {
            kernel_hal::crc32c_sw(data)
        }
    }

    fn early_init() {
        // Enable FP/NEON/ASIMD in EL1 and EL0 (CPACR_EL1.FPEN = 0b11)
        unsafe {
            let mut cpacr: u64;
            asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nomem, nostack));
            cpacr |= 0b11 << 20;
            asm!("msr cpacr_el1, {}; isb", in(reg) cpacr, options(nomem, nostack));
        }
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
        // Install VBAR_EL1 vectors BEFORE enabling GICv3/Apple AIC + timer IRQs
        syscall::install_vectors();
        let ticks_per_ms = if PAGE_SIZE_BYTES == 16384 {
            apple::init_aic_and_timer(tick_hz)
        } else {
            gic::init_gicv3_and_timer(tick_hz)
        };
        TimerInfo {
            irq_chip_name: if PAGE_SIZE_BYTES == 16384 {
                "apple-aic"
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

    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
        // GICv3 ITS GITS_TRANSLATER / Apple AIC MSI target placeholder
        MsiConfig {
            address: 0x0808_0040 | ((target.0 as u64) << 16),
            data: vector as u32,
        }
    }

    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { context::dinoforge_aarch64_switch(old, new) };
    }

    fn cpu_id() -> CpuId {
        let mpidr: u64;
        unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
        CpuId((mpidr & 0xFF) as u32)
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

    #[inline(always)]
    fn disable_irqs() {
        unsafe { asm!("msr daifset, #2", options(nomem, nostack)) };
    }

    #[inline(always)]
    fn enable_irqs() {
        unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
    }

    #[inline(always)]
    fn halt_once() {
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }

    fn halt_loop() -> ! {
        loop {
            Self::disable_irqs();
            Self::halt_once();
        }
    }

    #[inline(always)]
    fn spin_hint() {
        core::hint::spin_loop();
    }
}

pub struct Aarch64CoherentDma;

impl DmaCoherency for Aarch64CoherentDma {
    const COHERENT: bool = true;
    #[inline(always)]
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    #[inline(always)]
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}
