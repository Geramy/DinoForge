#[cfg(target_arch = "x86_64")]
use core::arch::asm;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

/// Maximum supported logical CPUs with dedicated per-CPU GDT, TSS, and IST1 double-fault stack.
pub const MAX_CPUS: usize = 64;

const DOUBLE_FAULT_STACK_SIZE: usize = 32768;

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
struct DescriptorTablePtr {
    limit: u16,
    base: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Tss64 {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

impl Tss64 {
    const fn empty() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: core::mem::size_of::<Tss64>() as u16,
        }
    }
}

#[repr(align(16))]
#[derive(Clone, Copy)]
struct AlignedStack([u8; DOUBLE_FAULT_STACK_SIZE]);

#[repr(C, align(16))]
struct PerCpuGdtTss {
    /// 7-entry GDT: Null, Kernel CS, Kernel DS, User DS, User CS, TSS (low + high).
    gdt: [u64; 7],
    tss: Tss64,
    df_stack: AlignedStack,
}

impl PerCpuGdtTss {
    const fn new() -> Self {
        Self {
            gdt: [
                0x0000_0000_0000_0000, // 0x00: null
                0x00AF_9A00_0000_FFFF, // 0x08: kernel code (64-bit)
                0x00CF_9200_0000_FFFF, // 0x10: kernel data
                0x00CF_F200_0000_FFFF, // 0x18: user data (DPL=3, before user code for SYSRET)
                0x00AF_FA00_0000_FFFF, // 0x20: user code (DPL=3, 64-bit)
                0,                     // 0x28: TSS low (filled at init)
                0,                     // 0x30: TSS high (filled at init)
            ],
            tss: Tss64::empty(),
            df_stack: AlignedStack([0; DOUBLE_FAULT_STACK_SIZE]),
        }
    }
}

static mut PER_CPU_GDT: [PerCpuGdtTss; MAX_CPUS] = [const { PerCpuGdtTss::new() }; MAX_CPUS];

#[inline]
fn current_cpu_index() -> usize {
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
        ((ebx >> 24) as usize) % MAX_CPUS
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Initializes and loads the per-CPU GDT + TSS + IST1 double-fault stack for `cpu_id`.
pub fn init_cpu(cpu_id: usize) {
    let idx = cpu_id % MAX_CPUS;
    unsafe {
        let slot = &mut *(&raw mut PER_CPU_GDT[idx]);
        let df_top = (&raw const slot.df_stack.0 as *const u8 as u64)
            + DOUBLE_FAULT_STACK_SIZE as u64;
        slot.tss.ist[0] = df_top & !15;
        slot.tss.iomap_base = core::mem::size_of::<Tss64>() as u16;

        let tss_base = &raw const slot.tss as u64;
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;

        let low = (tss_limit & 0xFFFF)
            | ((tss_base & 0xFF_FFFF) << 16)
            | (0x89u64 << 40) // Present, DPL=0, 64-bit available TSS (0x9)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let high = tss_base >> 32;

        slot.gdt[5] = low;
        slot.gdt[6] = high;

        #[cfg(target_arch = "x86_64")]
        {
            let gdtr = DescriptorTablePtr {
                limit: (core::mem::size_of::<[u64; 7]>() - 1) as u16,
                base: &raw const slot.gdt as u64,
            };

            asm!(
                "lgdt [{gdtr}]",
                "mov ax, {kds}",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "xor ax, ax",
                "mov fs, ax",
                "mov gs, ax",
                "push {kcs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "ltr {tss:x}",
                gdtr = in(reg) &gdtr,
                kcs = const KERNEL_CS as u64,
                kds = const KERNEL_DS,
                tss = in(reg) TSS_SEL,
                out("rax") _,
                options(preserves_flags)
            );
        }
    }
}

/// Initializes GDT + TSS for the current CPU (identified via CPUID initial APIC ID).
pub fn init() {
    init_cpu(current_cpu_index());
}

/// Updates `TSS.rsp[0]` for a specific CPU slot.
pub fn set_kernel_rsp0_for_cpu(cpu_id: usize, rsp0: u64) {
    let idx = cpu_id % MAX_CPUS;
    unsafe {
        (*(&raw mut PER_CPU_GDT[idx])).tss.rsp[0] = rsp0;
    }
}

/// Updates `TSS.rsp[0]` for the currently executing CPU.
pub fn set_kernel_rsp0(rsp0: u64) {
    set_kernel_rsp0_for_cpu(current_cpu_index(), rsp0);
}
