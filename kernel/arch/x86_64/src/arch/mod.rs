//! `X86_64Arch` implementation of `kernel_hal::Arch`.

mod bus;
mod irq_helpers;
mod pmu;

pub use bus::{X86PortIoBus, X86_64DmaCoherency};

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::platform::{CoreClass, PmuStallSample};
use kernel_hal::{
    Arch, CpuId, HalError, MsiConfig, PageTable, SyscallHandler, TimerInfo, VmRegions,
};

use crate::{apic, context, cpu, gdt, idt, paging, simd_mem, smp, syscall};

pub struct X86_64Arch;

impl X86_64Arch {
    /// Decodes Intel `CPUID.(EAX=1AH, ECX=0):EAX[31:24]` hybrid core-type byte.
    #[inline]
    pub const fn cpuid_hybrid_to_core_class(core_type: u8) -> CoreClass {
        pmu::cpuid_hybrid_to_core_class(core_type)
    }
}

impl Arch for X86_64Arch {
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
    const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;
    const USER_STACK_ENTRY_OFFSET: u64 = 8; // SysV AMD64 ABI requires rsp % 16 == 8 on _start

    type PageTable = paging::X86_64PageTable;
    type Context = context::X86_64Context;

    fn crc32c(data: &[u8]) -> u32 {
        #[cfg(target_feature = "sse4.2")]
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
                let mut acc = crc as u64;
                unsafe {
                    asm!(
                        "crc32 {acc}, {chunk}",
                        acc = inout(reg) acc,
                        chunk = in(reg) chunk,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                crc = acc as u32;
                i += 8;
            }
            while i < data.len() {
                let byte = data[i];
                unsafe {
                    asm!(
                        "crc32 {crc:e}, {b}",
                        crc = inout(reg) crc,
                        b = in(reg_byte) byte,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                i += 1;
            }
            !crc
        }
        #[cfg(not(target_feature = "sse4.2"))]
        {
            kernel_hal::crc32c_sw(data)
        }
    }

    fn early_init() {
        cpu::enable_simd_and_xsave();
        drv_sec_amd_psp::register_sev_snp_cpuid_provider(cpu::probe_sev_snp_cpuid);
    }

    fn simd_move_width_bytes() -> usize {
        simd_mem::active_width_bytes()
    }

    fn simd_move_engine_name() -> &'static str {
        simd_mem::active_engine_name()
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
        paging::X86_64PageTable::from_active_cr3()
    }

    fn clear_lower_half(pt: &mut Self::PageTable) {
        pt.clear_lower_half();
        Self::PageTable::flush_all_local();
    }

    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
        gdt::init();
        idt::init();
        apic::init(tick_hz)
    }

    fn init_syscalls(handler: SyscallHandler) {
        syscall::init(handler);
    }

    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { syscall::enter_ring3(entry_va, user_sp) }
    }

    fn exit_userspace(exit_code: isize) -> ! {
        syscall::exit_ring3_to_kernel(exit_code)
    }

    fn timer_ticks() -> u64 {
        idt::timer_ticks()
    }

    #[inline]
    fn now_ns() -> u64 {
        apic::tsc_now_ns().unwrap_or_else(|| Self::timer_ticks().saturating_mul(10_000_000))
    }

    #[inline]
    fn arm_subtick_timer_ns(delta_ns: u64) {
        apic::arm_subtick_oneshot_ns(delta_ns);
    }

    fn register_timer_hook(hook: fn()) {
        idt::register_timer_hook(hook);
    }

    fn register_resched_hook(hook: fn()) {
        idt::register_resched_hook(hook);
    }

    fn flush_tlb_shootdown_ipi() {
        paging::flush_tlb_shootdown_ipi();
    }

    #[inline]
    fn flush_icache_range(_va: u64, _len: usize) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("mfence", options(nostack, preserves_flags));
        }
    }

    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
        apic::allocate_msi(target, vector)
    }

    fn send_resched_ipi() {
        apic::send_resched_ipi();
    }

    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        let cpu = Self::cpu_id().0 as usize;
        if !old.is_null() && unsafe { (*old).kstack_top == 0 } {
            unsafe {
                (*old).kstack_top = syscall::get_cpu_kernel_stack(cpu);
            }
        }
        if !new.is_null() {
            let ktop = unsafe { (*new).kstack_top };
            if ktop != 0 {
                syscall::set_cpu_kernel_stack(cpu, ktop);
            }
        }
        unsafe { context::dinoforge_switch_context(old, new) };
    }

    #[inline]
    fn simd_lazy_trapping_supported() -> bool {
        true
    }

    #[inline]
    fn arm_lazy_simd_trap() {
        cpu::arm_lazy_simd_trap();
    }

    #[inline]
    fn disarm_lazy_simd_trap() {
        cpu::disarm_lazy_simd_trap();
    }

    #[inline]
    fn is_lazy_simd_trap_armed() -> bool {
        cpu::is_lazy_simd_trap_armed()
    }

    unsafe fn save_simd_state(ctx: *mut Self::Context) {
        if !ctx.is_null() {
            unsafe {
                (*ctx).simd_dirty = 1;
                context::dinoforge_save_xsave(ctx);
            }
        }
    }

    unsafe fn restore_simd_state(ctx: *const Self::Context) {
        if !ctx.is_null() {
            unsafe { context::dinoforge_restore_xsave(ctx) };
        }
    }

    unsafe fn switch_context_lazy(
        old: *mut Self::Context,
        new: *const Self::Context,
        old_simd_dirty: bool,
        new_simd_dirty: bool,
    ) {
        let cpu = Self::cpu_id().0 as usize;
        if !old.is_null() {
            unsafe {
                if (*old).kstack_top == 0 {
                    (*old).kstack_top = syscall::get_cpu_kernel_stack(cpu);
                }
                (*old).simd_dirty = old_simd_dirty as u64;
            }
        }
        if !new.is_null() {
            let ktop = unsafe { (*new).kstack_top };
            if ktop != 0 {
                syscall::set_cpu_kernel_stack(cpu, ktop);
            }
        }
        if !old_simd_dirty && !new_simd_dirty {
            Self::arm_lazy_simd_trap();
            unsafe { context::dinoforge_switch_context_gpr_only(old, new) };
            return;
        }
        if old_simd_dirty && !new_simd_dirty {
            unsafe { context::dinoforge_save_xsave(old) };
            Self::arm_lazy_simd_trap();
            unsafe { context::dinoforge_switch_context_gpr_only(old, new) };
            return;
        }
        if !old_simd_dirty && new_simd_dirty {
            Self::disarm_lazy_simd_trap();
            unsafe {
                context::dinoforge_restore_xsave(new);
                context::dinoforge_switch_context_gpr_only(old, new);
            }
            return;
        }
        Self::disarm_lazy_simd_trap();
        unsafe { context::dinoforge_switch_context(old, new) };
    }

    fn cpu_id() -> CpuId {
        #[cfg(target_arch = "x86_64")]
        {
            let ebx: u32;
            unsafe {
                asm!(
                    "push rbx",
                    "cpuid",
                    "mov esi, ebx",
                    "pop rbx",
                    inout("eax") 1u32 => _,
                    out("esi") ebx,
                    out("ecx") _,
                    out("edx") _,
                    options(nomem, preserves_flags)
                );
            }
            CpuId(ebx >> 24)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            CpuId(0)
        }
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
        smp::start_secondary_core(core_id, entry_phys)
    }

    #[inline(always)]
    fn disable_irqs() {
        irq_helpers::disable_irqs();
    }

    #[inline(always)]
    fn enable_irqs() {
        irq_helpers::enable_irqs();
    }

    #[inline(always)]
    fn save_and_disable_irqs() -> u64 {
        irq_helpers::save_and_disable_irqs()
    }

    #[inline(always)]
    fn restore_irqs(state: u64) {
        irq_helpers::restore_irqs(state);
    }

    #[inline(always)]
    fn halt_once() {
        irq_helpers::halt_once();
    }

    fn halt_loop() -> ! {
        irq_helpers::halt_loop()
    }

    #[inline(always)]
    fn spin_hint() {
        core::hint::spin_loop();
    }
}
