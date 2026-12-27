use core::arch::asm;

pub const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NO_EXECUTE: u64 = 1 << 63;

const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

pub struct FramePool {
    next_phys: u64,
    end_phys: u64,
}

impl FramePool {
    pub fn new(base_phys: u64, num_pages: usize) -> Self {
        Self {
            next_phys: base_phys,
            end_phys: base_phys + (num_pages as u64) * 4096,
        }
    }

    pub fn alloc_zeroed(&mut self) -> Result<u64, &'static str> {
        if self.next_phys + 4096 > self.end_phys {
            return Err("bootloader page-table frame pool exhausted");
        }
        let phys = self.next_phys;
        self.next_phys += 4096;
        unsafe {
            core::ptr::write_bytes(phys as *mut u8, 0, 4096);
        }
        Ok(phys)
    }
}

pub struct PageTableBuilder {
    pub pml4_phys: u64,
    pool: FramePool,
}

impl PageTableBuilder {
    pub fn new(mut pool: FramePool) -> Result<Self, &'static str> {
        let pml4_phys = pool.alloc_zeroed()?;
        Ok(Self { pml4_phys, pool })
    }

    fn get_or_create_table(
        &mut self,
        table_phys: u64,
        index: usize,
    ) -> Result<u64, &'static str> {
        let entries = unsafe { core::slice::from_raw_parts_mut(table_phys as *mut u64, 512) };
        let entry = entries[index];
        if (entry & PTE_PRESENT) != 0 {
            if (entry & PTE_HUGE) != 0 {
                return Err("attempted to descend into huge page mapping");
            }
            Ok(entry & ADDR_MASK)
        } else {
            let next = self.pool.alloc_zeroed()?;
            entries[index] = next | PTE_PRESENT | PTE_WRITABLE;
            Ok(next)
        }
    }

    pub fn map_2m(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let pml4_i = ((va >> 39) & 0x1ff) as usize;
        let pdpt_i = ((va >> 30) & 0x1ff) as usize;
        let pd_i = ((va >> 21) & 0x1ff) as usize;

        let pdpt = self.get_or_create_table(self.pml4_phys, pml4_i)?;
        let pd = self.get_or_create_table(pdpt, pdpt_i)?;

        let pd_entries = unsafe { core::slice::from_raw_parts_mut(pd as *mut u64, 512) };
        pd_entries[pd_i] = (pa & !0x1f_ffff) | flags | PTE_PRESENT | PTE_HUGE;
        Ok(())
    }

    pub fn map_4k(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let pml4_i = ((va >> 39) & 0x1ff) as usize;
        let pdpt_i = ((va >> 30) & 0x1ff) as usize;
        let pd_i = ((va >> 21) & 0x1ff) as usize;
        let pt_i = ((va >> 12) & 0x1ff) as usize;

        let pdpt = self.get_or_create_table(self.pml4_phys, pml4_i)?;
        let pd = self.get_or_create_table(pdpt, pdpt_i)?;
        let pt = self.get_or_create_table(pd, pd_i)?;

        let pt_entries = unsafe { core::slice::from_raw_parts_mut(pt as *mut u64, 512) };
        pt_entries[pt_i] = (pa & ADDR_MASK) | flags | PTE_PRESENT;
        Ok(())
    }
}

/// Switches to the newly built higher-half page tables, enables NXE + SSE/AVX/XSAVE, sets a
/// SysV-ABI-aligned higher-half stack, and calls the kernel entry point.
///
/// # Safety
/// Must be called only after `ExitBootServices`, with `pml4_phys` identity-mapping this function
/// and HHDM/kernel mappings valid for `stack_top_virt`, `boot_info_virt`, and `entry_virt`.
pub unsafe fn jump_to_kernel(
    pml4_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
) -> ! {
    unsafe {
        // 1. Enable IA32_EFER.NXE (bit 11) so PTE_NO_EXECUTE does not cause reserved-bit #PF
        let mut efer_lo: u32;
        let mut efer_hi: u32;
        asm!(
            "rdmsr",
            in("ecx") 0xC000_0080u32,
            out("eax") efer_lo,
            out("edx") efer_hi,
            options(nomem, nostack, preserves_flags)
        );
        efer_lo |= 1 << 11;
        asm!(
            "wrmsr",
            in("ecx") 0xC000_0080u32,
            in("eax") efer_lo,
            in("edx") efer_hi,
            options(nomem, nostack, preserves_flags)
        );

        // 2. Enable SSE + XSAVE + AVX so `-C target-cpu=x86-64-v3` kernel code runs natively
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 &= !(1 << 2); // Clear EM
        cr0 |= 1 << 1;    // Set MP
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let ecx: u32;
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            out("ecx") ecx,
            out("edx") _,
            options(nomem, preserves_flags)
        );
        let has_xsave = (ecx & (1 << 26)) != 0;
        let has_avx = (ecx & (1 << 28)) != 0;

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= (1 << 9) | (1 << 10); // OSFXSR | OSXMMEXCPT
        if has_xsave {
            cr4 |= 1 << 18; // OSXSAVE
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        if has_xsave {
            let mut xcr0: u64 = 0b11; // x87 + SSE
            if has_avx {
                xcr0 |= 1 << 2; // AVX
            }
            asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xcr0 as u32,
                in("edx") (xcr0 >> 32) as u32,
                options(nomem, nostack, preserves_flags)
            );
        }

        // 3. Switch CR3, switch to higher-half stack (16-byte aligned before `call` -> rsp%16==8 on entry),
        //    pass boot_info_virt in rdi (SysV AMD64 arg 0), and call kernel _start.
        asm!(
            "cli",
            "mov cr3, {pml4}",
            "mov rsp, {stack}",
            "and rsp, -16",
            "mov rdi, {boot_info}",
            "call {entry}",
            "2: hlt",
            "jmp 2b",
            pml4 = in(reg) pml4_phys,
            stack = in(reg) stack_top_virt,
            boot_info = in(reg) boot_info_virt,
            entry = in(reg) entry_virt,
            options(noreturn)
        );
    }
}
