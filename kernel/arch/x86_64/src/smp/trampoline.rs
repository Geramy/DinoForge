//! 16-bit real-mode -> 32-bit protected-mode -> 64-bit long-mode AP startup trampoline builder.

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::HalError;

/// Offsets within the 4 KiB AP trampoline page.
pub const AP_TRAMPOLINE_PM32_OFF: u32 = 0x20;
pub const AP_TRAMPOLINE_LM64_OFF: u32 = 0x68;
pub const AP_TRAMPOLINE_GDT_OFF: usize = 0x100;
pub const AP_TRAMPOLINE_GDTR_OFF: usize = 0x120;
pub const AP_TRAMPOLINE_CR3_OFF: usize = 0x128;
pub const AP_TRAMPOLINE_STACK_OFF: usize = 0x130;
pub const AP_TRAMPOLINE_ENTRY_OFF: usize = 0x138;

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
