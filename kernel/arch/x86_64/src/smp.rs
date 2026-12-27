//! x86_64 SMP secondary-core bring-up (16->32->64 AP trampoline + LAPIC INIT-SIPI-SIPI) and
//! `IA32_FS_BASE` user TLS.

use crate::{gdt, idt};
#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError};

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const IA32_X2APIC_ICR_MSR: u32 = 0x830;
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

/// Offsets within the 4 KiB AP trampoline page.
pub const AP_TRAMPOLINE_PM32_OFF: u32 = 0x20;
pub const AP_TRAMPOLINE_LM64_OFF: u32 = 0x68;
pub const AP_TRAMPOLINE_GDT_OFF: usize = 0x100;
pub const AP_TRAMPOLINE_GDTR_OFF: usize = 0x120;
pub const AP_TRAMPOLINE_CR3_OFF: usize = 0x128;
pub const AP_TRAMPOLINE_STACK_OFF: usize = 0x130;
pub const AP_TRAMPOLINE_ENTRY_OFF: usize = 0x138;

static AP_ENTRY_CALLBACK: AtomicU64 = AtomicU64::new(0);
static AP_ONLINE_COUNT: AtomicU64 = AtomicU64::new(0);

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

/// Builds a real 16-bit real-mode -> 32-bit protected-mode -> 64-bit long-mode AP startup
/// trampoline inside `buf` configured to run at physical page `phys_page` (`< 1 MiB`, 4 KiB aligned).
///
/// The trampoline:
/// 1. Starts in 16-bit real mode (`CS = phys_page >> 4, IP = 0`), loads the temporary GDT at
///    `phys_page + 0x100`, enables `CR0.PE`, and far-jumps to 32-bit protected mode (`+0x20`).
/// 2. Enables `CR4.PAE`, loads `cr3`, sets `IA32_EFER.LME | NXE`, enables `CR0.PG | WP | PE`,
///    and far-jumps to 64-bit long mode (`+0x68`).
/// 3. Loads `stack_top`, reads initial APIC ID into `rdi`, and calls `entry_fn(apic_id: u64) -> !`.
pub fn build_ap_trampoline_page(
    buf: &mut [u8; 4096],
    phys_page: u64,
    cr3: u64,
    stack_top: u64,
    entry_fn: u64,
) -> Result<(), HalError> {
    if phys_page == 0
        || (phys_page & 0xFFF) != 0
        || phys_page >= 0x10_0000
        || (cr3 & 0xFFF) != 0
        || cr3 > u32::MAX as u64
    {
        return Err(HalError::InvalidAlignment);
    }

    buf.fill(0);

    let base = phys_page as u32;
    let pm32_addr = base + AP_TRAMPOLINE_PM32_OFF;
    let lm64_addr = base + AP_TRAMPOLINE_LM64_OFF;

    // Stage 1 (0x00..0x20): 16-bit Real Mode
    let mut s1 = [0u8; 32];
    s1[0x00] = 0xFA; // cli
    s1[0x01] = 0xFC; // cld
    s1[0x02..0x04].copy_from_slice(&[0x8C, 0xC8]); // mov ax, cs
    s1[0x04..0x06].copy_from_slice(&[0x8E, 0xD8]); // mov ds, ax
    s1[0x06..0x08].copy_from_slice(&[0x8E, 0xC0]); // mov es, ax
    s1[0x08..0x0A].copy_from_slice(&[0x8E, 0xD0]); // mov ss, ax
    // o32 lgdt [0x0120]
    s1[0x0A..0x10].copy_from_slice(&[0x66, 0x0F, 0x01, 0x16, 0x20, 0x01]);
    s1[0x10..0x13].copy_from_slice(&[0x0F, 0x20, 0xC0]); // mov eax, cr0
    s1[0x13..0x15].copy_from_slice(&[0x0C, 0x01]); // or al, 1 (PE)
    s1[0x15..0x18].copy_from_slice(&[0x0F, 0x22, 0xC0]); // mov cr0, eax
    // jmp far dword 0x0008:pm32_addr
    s1[0x18] = 0x66;
    s1[0x19] = 0xEA;
    s1[0x1A..0x1E].copy_from_slice(&pm32_addr.to_le_bytes());
    s1[0x1E..0x20].copy_from_slice(&0x0008u16.to_le_bytes());
    buf[0x00..0x20].copy_from_slice(&s1);

    // Stage 2 (0x20..0x68): 32-bit Protected Mode
    let mut s2 = [0x90u8; 0x48];
    s2[0x00..0x04].copy_from_slice(&[0x66, 0xB8, 0x10, 0x00]); // mov ax, 0x10
    s2[0x04..0x06].copy_from_slice(&[0x8E, 0xD8]); // mov ds, ax
    s2[0x06..0x08].copy_from_slice(&[0x8E, 0xC0]); // mov es, ax
    s2[0x08..0x0A].copy_from_slice(&[0x8E, 0xD0]); // mov ss, ax
    s2[0x0A..0x0C].copy_from_slice(&[0x8E, 0xE0]); // mov fs, ax
    s2[0x0C..0x0E].copy_from_slice(&[0x8E, 0xE8]); // mov gs, ax
    s2[0x0E] = 0xBD; // mov ebp, phys_page
    s2[0x0F..0x13].copy_from_slice(&base.to_le_bytes());
    s2[0x13..0x16].copy_from_slice(&[0x0F, 0x20, 0xE0]); // mov eax, cr4
    s2[0x16..0x19].copy_from_slice(&[0x83, 0xC8, 0x20]); // or eax, 0x20 (PAE)
    s2[0x19..0x1C].copy_from_slice(&[0x0F, 0x22, 0xE0]); // mov cr4, eax
    // mov eax, [ebp + 0x128] (cr3)
    s2[0x1C..0x22].copy_from_slice(&[0x8B, 0x85, 0x28, 0x01, 0x00, 0x00]);
    s2[0x22..0x25].copy_from_slice(&[0x0F, 0x22, 0xD8]); // mov cr3, eax
    // mov ecx, 0xC0000080 (IA32_EFER); rdmsr; or eax, 0x900 (LME|NXE); wrmsr
    s2[0x25..0x2A].copy_from_slice(&[0xB9, 0x80, 0x00, 0x00, 0xC0]);
    s2[0x2A..0x2C].copy_from_slice(&[0x0F, 0x32]);
    s2[0x2C..0x31].copy_from_slice(&[0x0D, 0x00, 0x09, 0x00, 0x00]);
    s2[0x31..0x33].copy_from_slice(&[0x0F, 0x30]);
    // mov eax, cr0; or eax, 0x80010001 (PG|WP|PE); mov cr0, eax
    s2[0x33..0x36].copy_from_slice(&[0x0F, 0x20, 0xC0]);
    s2[0x36..0x3B].copy_from_slice(&[0x0D, 0x01, 0x00, 0x01, 0x80]);
    s2[0x3B..0x3E].copy_from_slice(&[0x0F, 0x22, 0xC0]);
    // jmp far 0x0018:lm64_addr
    s2[0x3E] = 0xEA;
    s2[0x3F..0x43].copy_from_slice(&lm64_addr.to_le_bytes());
    s2[0x43..0x45].copy_from_slice(&0x0018u16.to_le_bytes());
    buf[0x20..0x68].copy_from_slice(&s2);

    // Stage 3 (0x68..0x9E): 64-bit Long Mode
    let s3: &[u8] = &[
        0x66, 0xB8, 0x10, 0x00, // mov ax, 0x10
        0x8E, 0xD8, // mov ds, ax
        0x8E, 0xC0, // mov es, ax
        0x8E, 0xD0, // mov ss, ax
        0x31, 0xC0, // xor eax, eax
        0x8E, 0xE0, // mov fs, ax
        0x8E, 0xE8, // mov gs, ax
        0x48, 0x8B, 0xA5, 0x30, 0x01, 0x00, 0x00, // mov rsp, [rbp + 0x130] (stack_top)
        0x48, 0x83, 0xE4, 0xF0, // and rsp, -16
        0x48, 0x8B, 0x85, 0x38, 0x01, 0x00, 0x00, // mov rax, [rbp + 0x138] (entry_fn)
        0x50, // push rax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0x0F, 0xA2, // cpuid
        0xC1, 0xEB, 0x18, // shr ebx, 24
        0x89, 0xDF, // mov edi, ebx (apic_id -> arg0)
        0x58, // pop rax
        0xFF, 0xD0, // call rax (entry_fn(apic_id))
        0xFA, // cli
        0xF4, // hlt
        0xEB, 0xFC, // jmp -4
    ];
    buf[0x68..0x68 + s3.len()].copy_from_slice(s3);

    // Temporary GDT at +0x100 (4 descriptors = 32 bytes): Null, Code32, Data32/64, Code64
    let gdt_entries: [u64; 4] = [
        0x0000_0000_0000_0000, // 0x00: null
        0x00CF_9A00_0000_FFFF, // 0x08: 32-bit flat code
        0x00CF_9200_0000_FFFF, // 0x10: flat data
        0x00AF_9A00_0000_FFFF, // 0x18: 64-bit long mode code
    ];
    for (i, entry) in gdt_entries.iter().enumerate() {
        let off = AP_TRAMPOLINE_GDT_OFF + i * 8;
        buf[off..off + 8].copy_from_slice(&entry.to_le_bytes());
    }

    // GDTR at +0x120 (u16 limit = 31, u32 base = phys_page + 0x100)
    let gdt_limit: u16 = 31;
    let gdt_base: u32 = base + AP_TRAMPOLINE_GDT_OFF as u32;
    buf[AP_TRAMPOLINE_GDTR_OFF..AP_TRAMPOLINE_GDTR_OFF + 2]
        .copy_from_slice(&gdt_limit.to_le_bytes());
    buf[AP_TRAMPOLINE_GDTR_OFF + 2..AP_TRAMPOLINE_GDTR_OFF + 6]
        .copy_from_slice(&gdt_base.to_le_bytes());

    // Boot parameters at +0x128, +0x130, +0x138
    buf[AP_TRAMPOLINE_CR3_OFF..AP_TRAMPOLINE_CR3_OFF + 8].copy_from_slice(&cr3.to_le_bytes());
    buf[AP_TRAMPOLINE_STACK_OFF..AP_TRAMPOLINE_STACK_OFF + 8]
        .copy_from_slice(&stack_top.to_le_bytes());
    buf[AP_TRAMPOLINE_ENTRY_OFF..AP_TRAMPOLINE_ENTRY_OFF + 8]
        .copy_from_slice(&entry_fn.to_le_bytes());

    Ok(())
}

/// Installs the 16->32->64-bit AP startup trampoline into the physical page at `phys_page`
/// (mapped via `hhdm_offset + phys_page`), configuring `cr3`, `stack_top`, and `entry_fn`.
///
/// # Safety
/// `phys_page` must refer to a writable, identity-mapped, 4 KiB-aligned low-memory page (`< 1 MiB`)
/// also mapped at `hhdm_offset + phys_page`.
pub unsafe fn install_ap_trampoline(
    phys_page: u64,
    hhdm_offset: u64,
    cr3: u64,
    stack_top: u64,
    entry_fn: u64,
) -> Result<(), HalError> {
    let mut page = [0u8; 4096];
    build_ap_trampoline_page(&mut page, phys_page, cr3, stack_top, entry_fn)?;
    let dst = (hhdm_offset + phys_page) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(page.as_ptr(), dst, 4096);
        #[cfg(target_arch = "x86_64")]
        asm!("mfence", options(nostack, preserves_flags));
    }
    Ok(())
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
    crate::enable_simd_and_xsave();
    gdt::init_cpu(cpu_id as usize);
    idt::load_idt();
    AP_ONLINE_COUNT.fetch_add(1, Ordering::Release);

    let cb = AP_ENTRY_CALLBACK.load(Ordering::Acquire);
    if cb != 0 {
        let entry: fn(u64) -> ! = unsafe { core::mem::transmute(cb as usize) };
        entry(cpu_id);
    }

    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("sti; hlt", options(nomem, nostack));
        }
        #[cfg(not(target_arch = "x86_64"))]
        core::hint::spin_loop();
    }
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
pub fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
    send_init_sipi_sipi(core_id.0, entry_phys)
}

/// Writes the Ring-3 Thread-Local Storage base address to `IA32_FS_BASE` (`0xC000_0100`).
#[inline]
pub fn set_user_tls(base: u64) {
    unsafe { wrmsr(IA32_FS_BASE_MSR, base) };
}

/// Reads the current Ring-3 Thread-Local Storage base address from `IA32_FS_BASE` (`0xC000_0100`).
#[inline]
pub fn get_user_tls() -> u64 {
    unsafe { rdmsr(IA32_FS_BASE_MSR) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ap_trampoline_encodes_real_protected_and_long_mode_transitions() {
        let mut page = [0u8; 4096];
        let phys_page = 0x8000u64;
        let cr3 = 0x0010_2000u64;
        let stack_top = 0xffff_8000_0123_4000u64;
        let entry_fn = 0xffff_ffff_8000_9abc_u64;

        build_ap_trampoline_page(&mut page, phys_page, cr3, stack_top, entry_fn).unwrap();

        // Real-mode prologue: cli; cld; mov ax, cs
        assert_eq!(&page[0x00..0x04], &[0xFA, 0xFC, 0x8C, 0xC8]);
        // Far jump to 32-bit protected mode at phys_page + 0x20, selector 0x0008
        assert_eq!(page[0x18], 0x66);
        assert_eq!(page[0x19], 0xEA);
        assert_eq!(
            u32::from_le_bytes(page[0x1A..0x1E].try_into().unwrap()),
            0x8020
        );
        assert_eq!(
            u16::from_le_bytes(page[0x1E..0x20].try_into().unwrap()),
            0x0008
        );
        // Far jump to 64-bit long mode at phys_page + 0x68, selector 0x0018
        assert_eq!(page[0x5E], 0xEA);
        assert_eq!(
            u32::from_le_bytes(page[0x5F..0x63].try_into().unwrap()),
            0x8068
        );
        assert_eq!(
            u16::from_le_bytes(page[0x63..0x65].try_into().unwrap()),
            0x0018
        );

        // Verify GDTR & boot parameter slots
        assert_eq!(
            u16::from_le_bytes(
                page[AP_TRAMPOLINE_GDTR_OFF..AP_TRAMPOLINE_GDTR_OFF + 2]
                    .try_into()
                    .unwrap()
            ),
            31
        );
        assert_eq!(
            u32::from_le_bytes(
                page[AP_TRAMPOLINE_GDTR_OFF + 2..AP_TRAMPOLINE_GDTR_OFF + 6]
                    .try_into()
                    .unwrap()
            ),
            0x8100
        );
        assert_eq!(
            u64::from_le_bytes(
                page[AP_TRAMPOLINE_CR3_OFF..AP_TRAMPOLINE_CR3_OFF + 8]
                    .try_into()
                    .unwrap()
            ),
            cr3
        );
        assert_eq!(
            u64::from_le_bytes(
                page[AP_TRAMPOLINE_STACK_OFF..AP_TRAMPOLINE_STACK_OFF + 8]
                    .try_into()
                    .unwrap()
            ),
            stack_top
        );
        assert_eq!(
            u64::from_le_bytes(
                page[AP_TRAMPOLINE_ENTRY_OFF..AP_TRAMPOLINE_ENTRY_OFF + 8]
                    .try_into()
                    .unwrap()
            ),
            entry_fn
        );

        // Reject invalid alignment / > 1 MiB page
        assert_eq!(
            build_ap_trampoline_page(&mut page, 0x8001, cr3, stack_top, entry_fn),
            Err(HalError::InvalidAlignment)
        );
        assert_eq!(
            build_ap_trampoline_page(&mut page, 0x10_0000, cr3, stack_top, entry_fn),
            Err(HalError::InvalidAlignment)
        );
    }
}
