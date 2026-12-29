//! x86_64 SMP secondary-core bring-up (LAPIC INIT-SIPI-SIPI) and `IA32_FS_BASE` user TLS.

mod trampoline;

pub use trampoline::{
    AP_TRAMPOLINE_CR3_OFF, AP_TRAMPOLINE_ENTRY_OFF, AP_TRAMPOLINE_GDTR_OFF, AP_TRAMPOLINE_GDT_OFF,
    AP_TRAMPOLINE_LM64_OFF, AP_TRAMPOLINE_PM32_OFF, AP_TRAMPOLINE_STACK_OFF,
    build_ap_trampoline_page, install_ap_trampoline,
};

use crate::{gdt, idt, paging};
#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError, PageTable as _, VirtAddr};

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const IA32_X2APIC_ICR_MSR: u32 = 0x830;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const IA32_FS_BASE_MSR: u32 = 0xC000_0100;

const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
const APIC_BASE_PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

const LAPIC_ICR_LOW_OFF: u64 = 0x300;
const LAPIC_ICR_HIGH_OFF: u64 = 0x310;
const LAPIC_ICR_DELIVERY_PENDING: u32 = 1 << 12;

/// Delivery mode = INIT (0b101 << 8), Level = Assert (1 << 14), Edge-triggered (0 << 15).
const ICR_INIT_ASSERT: u32 = 0x0000_4500;
/// Delivery mode = SIPI (0b110 << 8), Level = Assert (1 << 14). Vector is OR'd into bits 7:0.
const ICR_SIPI_BASE: u32 = 0x0000_4600;

static AP_ENTRY_CALLBACK: AtomicU64 = AtomicU64::new(0);
static AP_ONLINE_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);

#[repr(C, align(4096))]
struct AlignedTable([u64; 512]);

static mut AP_BOOTSTRAP_PML4: AlignedTable = AlignedTable([0; 512]);
static mut AP_BOOTSTRAP_PDPT: AlignedTable = AlignedTable([0; 512]);
static mut AP_BOOTSTRAP_PD: AlignedTable = AlignedTable([0; 512]);

#[repr(C, align(16))]
struct ApStack([u8; 32768]);

static mut AP_STACKS: [ApStack; gdt::MAX_CPUS] = [const { ApStack([0; 32768]) }; gdt::MAX_CPUS];

#[inline]
fn virt_to_phys_fallback(pt: &paging::X86_64PageTable, va: u64) -> u64 {
    if let Some(pa) = pt.translate(VirtAddr::new(va)) {
        return pa.as_u64();
    }
    if va >= HHDM_OFFSET && va < 0xffff_ffff_8000_0000 {
        va - HHDM_OFFSET
    } else {
        va
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn rdmsr(_msr: u32) -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn wrmsr(_msr: u32, _val: u64) {}

#[inline]
fn spin_delay(iterations: u32) {
    for _ in 0..iterations {
        core::hint::spin_loop();
    }
}

fn wait_xapic_icr_idle(lapic_virt: u64) {
    let icr_low = (lapic_virt + LAPIC_ICR_LOW_OFF) as *const u32;
    for _ in 0..1_000_000u32 {
        let val = unsafe { core::ptr::read_volatile(icr_low) };
        if (val & LAPIC_ICR_DELIVERY_PENDING) == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

fn write_icr(x2apic: bool, lapic_virt: u64, apic_id: u32, icr_low: u32) {
    if x2apic {
        let value = ((apic_id as u64) << 32) | (icr_low as u64);
        unsafe {
            // Intel SDM Vol. 3A 11.12.9: serialize prior memory writes before x2APIC ICR WRMSR
            #[cfg(target_arch = "x86_64")]
            asm!("mfence", options(nostack, preserves_flags));
            wrmsr(IA32_X2APIC_ICR_MSR, value);
        }
    } else {
        wait_xapic_icr_idle(lapic_virt);
        unsafe {
            core::ptr::write_volatile(
                (lapic_virt + LAPIC_ICR_HIGH_OFF) as *mut u32,
                (apic_id & 0xFF) << 24,
            );
            core::ptr::write_volatile((lapic_virt + LAPIC_ICR_LOW_OFF) as *mut u32, icr_low);
        }
        wait_xapic_icr_idle(lapic_virt);
    }
}

/// Registers the Rust callback invoked by [`dinoforge_x86_64_ap_entry`] after per-CPU init.
pub fn register_ap_entry(entry: fn(u64) -> !) {
    AP_ENTRY_CALLBACK.store(entry as usize as u64, Ordering::Release);
}

/// Returns the number of secondary APs that have reached [`dinoforge_x86_64_ap_entry`].
pub fn ap_online_count() -> u64 {
    AP_ONLINE_COUNT.load(Ordering::Acquire)
}

/// Default 64-bit Rust AP entry point jumped to by the AP trampoline after switching to long mode.
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_x86_64_ap_entry(cpu_id: u64) -> ! {
    let kcr3 = KERNEL_CR3.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    if kcr3 != 0 {
        unsafe {
            asm!("mov cr3, {}", in(reg) kcr3, options(nostack, preserves_flags));
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = kcr3;

    crate::enable_simd_and_xsave();
    let idx = (cpu_id as usize).min(gdt::MAX_CPUS - 1);
    gdt::init_cpu(idx);
    idt::load_idt();
    crate::syscall::init_cpu(idx);
    crate::apic::init(100);
    AP_ONLINE_COUNT.fetch_add(1, Ordering::Release);

    let cb = AP_ENTRY_CALLBACK.load(Ordering::Acquire);
    if cb != 0 {
        let entry: fn(u64) -> ! = unsafe { core::mem::transmute(cb as usize) };
        entry(cpu_id);
    }

    crate::syscall::invoke_kernel_ap_idle(cpu_id);
}

/// Sends the Intel MP Specification INIT-SIPI-SIPI sequence to bring up an Application Processor.
///
/// `entry_phys` must be a 4 KiB-aligned real-mode trampoline address below 1 MiB (`< 0x10_0000`).
pub fn send_init_sipi_sipi(apic_id: u32, entry_phys: u64) -> Result<(), HalError> {
    if (entry_phys & 0xFFF) != 0 || entry_phys >= 0x10_0000 {
        return Err(HalError::InvalidAlignment);
    }

    let apic_base = unsafe { rdmsr(IA32_APIC_BASE_MSR) };
    if (apic_base & APIC_BASE_GLOBAL_ENABLE) == 0 {
        return Err(HalError::Unsupported);
    }

    let x2apic = (apic_base & APIC_BASE_X2APIC_ENABLE) != 0;
    if !x2apic && apic_id > 0xFF {
        return Err(HalError::Unsupported);
    }

    let lapic_virt = HHDM_OFFSET + (apic_base & APIC_BASE_PHYS_MASK);
    let sipi_vector = ((entry_phys >> 12) & 0xFF) as u32;

    // 1. Assert INIT IPI and wait (~10 ms equivalent spin window)
    write_icr(x2apic, lapic_virt, apic_id, ICR_INIT_ASSERT);
    spin_delay(200_000);

    // 2. First Startup IPI (SIPI) and wait (~200 us equivalent spin window)
    write_icr(x2apic, lapic_virt, apic_id, ICR_SIPI_BASE | sipi_vector);
    spin_delay(20_000);

    // 3. Second Startup IPI (SIPI) per Intel SDM Vol. 3A 11.4.4.1
    write_icr(x2apic, lapic_virt, apic_id, ICR_SIPI_BASE | sipi_vector);
    spin_delay(20_000);

    Ok(())
}

/// Starts a secondary x86_64 AP identified by its Local APIC ID (`core_id`).
///
/// When `entry_phys == 0`, installs the 16->32->64-bit AP trampoline at `0x8000` with a
/// temporary bootstrap PML4 covering both the low `<2 MiB` identity region and the higher-half
/// kernel mappings, then brings the AP up via INIT-SIPI-SIPI.
pub fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
    if entry_phys != 0 {
        return send_init_sipi_sipi(core_id.0, entry_phys);
    }

    let pt = paging::X86_64PageTable::from_active_cr3();
    let root_phys = pt.root_phys().as_u64();
    if root_phys == 0 {
        return Err(HalError::Unsupported);
    }
    KERNEL_CR3.store(root_phys, Ordering::Release);

    let cbit = paging::sev_cbit_mask();
    let pml4_src = unsafe { &*((HHDM_OFFSET + root_phys) as *const [u64; 512]) };
    let pml4_dst = unsafe { &mut *(&raw mut AP_BOOTSTRAP_PML4.0) };
    let pdpt_dst = unsafe { &mut *(&raw mut AP_BOOTSTRAP_PDPT.0) };
    let pd_dst = unsafe { &mut *(&raw mut AP_BOOTSTRAP_PD.0) };

    pml4_dst.fill(0);
    pdpt_dst.fill(0);
    pd_dst.fill(0);
    pml4_dst[256..512].copy_from_slice(&pml4_src[256..512]);

    let pdpt_phys = virt_to_phys_fallback(&pt, (&raw const AP_BOOTSTRAP_PDPT) as usize as u64);
    let pd_phys = virt_to_phys_fallback(&pt, (&raw const AP_BOOTSTRAP_PD) as usize as u64);
    let pml4_phys = virt_to_phys_fallback(&pt, (&raw const AP_BOOTSTRAP_PML4) as usize as u64);

    pd_dst[0] = 0x0000_0000_0000_0083 | cbit; // Present | Writable | 2 MiB page covering 0..2 MiB
    pdpt_dst[0] = (pd_phys & 0x000F_FFFF_FFFF_F000) | 0x3 | cbit;
    pml4_dst[0] = (pdpt_phys & 0x000F_FFFF_FFFF_F000) | 0x3 | cbit;

    let idx = (core_id.0 as usize).min(gdt::MAX_CPUS - 1);
    let stack_top = unsafe { (&raw const AP_STACKS[idx].0) as usize as u64 + 32768 };
    let entry_fn = dinoforge_x86_64_ap_entry as *const () as usize as u64;
    let boot_cr3 = pml4_phys | cbit;

    const AP_TRAMPOLINE_PHYS: u64 = 0x8000;
    unsafe {
        install_ap_trampoline(AP_TRAMPOLINE_PHYS, HHDM_OFFSET, boot_cr3, stack_top, entry_fn)?;
    }

    let before = ap_online_count();
    send_init_sipi_sipi(core_id.0, AP_TRAMPOLINE_PHYS)?;
    for _ in 0..2_000_000u32 {
        if ap_online_count() > before {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Ok(())
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_USER_TLS: [AtomicU64; gdt::MAX_CPUS] = [const { AtomicU64::new(0) }; gdt::MAX_CPUS];

/// Writes the Ring-3 Thread-Local Storage base address to `IA32_FS_BASE` (`0xC000_0100`).
#[inline]
pub fn set_user_tls(base: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        wrmsr(IA32_FS_BASE_MSR, base);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let cpu = (<crate::arch::X86_64Arch as kernel_hal::Arch>::cpu_id().0 as usize) % gdt::MAX_CPUS;
        HOST_USER_TLS[cpu].store(base, Ordering::Release);
    }
}

/// Reads the current Ring-3 Thread-Local Storage base address from `IA32_FS_BASE` (`0xC000_0100`).
#[inline]
pub fn get_user_tls() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        rdmsr(IA32_FS_BASE_MSR)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let cpu = (<crate::arch::X86_64Arch as kernel_hal::Arch>::cpu_id().0 as usize) % gdt::MAX_CPUS;
        HOST_USER_TLS[cpu].load(Ordering::Acquire)
    }
}
