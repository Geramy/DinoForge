#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::{
    Arch, CpuId, DmaCoherency, HalError, MsiConfig, PageTable, RegBus8, SyscallHandler, TimerInfo,
    VirtAddr, VmRegions,
};

use crate::{apic, context, cpu, gdt, idt, paging, simd_mem, smp, syscall};

pub struct X86_64Arch;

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

    fn register_timer_hook(hook: fn()) {
        idt::register_timer_hook(hook);
    }

    fn flush_tlb_shootdown_ipi() {
        paging::flush_tlb_shootdown_ipi();
    }

    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
        apic::allocate_msi(target, vector)
    }

    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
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
                    "mov {ebx_out:e}, ebx",
                    "pop rbx",
                    inout("eax") 1u32 => _,
                    ebx_out = out(reg) ebx,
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
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("cli", options(nomem, nostack, preserves_flags));
        }
    }

    #[inline(always)]
    fn enable_irqs() {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }

    #[inline(always)]
    fn halt_once() {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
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

/// x86_64 Port I/O register bus — isolated strictly inside `kernel/arch/x86_64`.
#[derive(Clone, Copy)]
pub struct X86PortIoBus {
    base: u16,
}

impl X86PortIoBus {
    pub const fn new(base: u16) -> Self {
        Self { base }
    }
}

impl RegBus8 for X86PortIoBus {
    #[inline]
    fn read8(&self, offset: u64) -> u8 {
        #[cfg(target_arch = "x86_64")]
        {
            let port = self.base.wrapping_add(offset as u16);
            let val: u8;
            unsafe {
                asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
            }
            val
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (self.base, offset);
            0
        }
    }

    #[inline]
    fn write8(&self, offset: u64, val: u8) {
        #[cfg(target_arch = "x86_64")]
        {
            let port = self.base.wrapping_add(offset as u16);
            unsafe {
                asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (self.base, offset, val);
        }
    }
}

/// x86_64 is cache-coherent for PCIe/DMA; cache maintenance ops compile away completely.
pub struct X86_64DmaCoherency;

impl DmaCoherency for X86_64DmaCoherency {
    const COHERENT: bool = true;

    #[inline(always)]
    fn clean_for_device(_va: VirtAddr, _len: usize) {}

    #[inline(always)]
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}
