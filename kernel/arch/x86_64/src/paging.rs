#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{
    FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Configurable AMD SEV / SEV-SNP PTE C-bit mask (0 when confidential computing is inactive).
static SEV_CBIT_MASK: AtomicU64 = AtomicU64::new(0);

/// Configures the AMD SEV-SNP encryption C-bit position (typically bit 47 or 51 on EPYC).
/// Passing `0` (or an out-of-range bit outside `40..=51`) disables C-bit insertion.
pub fn set_sev_cbit(bit: u8) {
    let mask = if (40..=51).contains(&bit) {
        1u64 << bit
    } else {
        0
    };
    SEV_CBIT_MASK.store(mask, Ordering::Release);
}

/// Returns the active AMD SEV-SNP PTE C-bit mask (`0` if disabled).
#[inline]
pub fn sev_cbit_mask() -> u64 {
    SEV_CBIT_MASK.load(Ordering::Relaxed)
}

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
const PTE_HUGE: u64 = 1 << 7;
const PTE_GLOBAL: u64 = 1 << 8;
const PTE_NO_EXECUTE: u64 = 1 << 63;

pub struct X86_64PageTable {
    pml4_phys: PhysAddr,
    hhdm_offset: u64,
}

impl X86_64PageTable {
    pub const fn from_root_with_hhdm(pml4_phys: PhysAddr, hhdm_offset: u64) -> Self {
        Self {
            pml4_phys,
            hhdm_offset,
        }
    }

    #[inline]
    fn phys_addr_mask() -> u64 {
        ADDR_MASK & !SEV_CBIT_MASK.load(Ordering::Relaxed)
    }

    pub fn from_active_cr3() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            let cr3: u64;
            unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
            Self {
                pml4_phys: PhysAddr::new(cr3 & Self::phys_addr_mask()),
                hhdm_offset: HHDM_OFFSET,
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self {
                pml4_phys: PhysAddr::new(0),
                hhdm_offset: HHDM_OFFSET,
            }
        }
    }

    pub fn root_phys(&self) -> PhysAddr {
        self.pml4_phys
    }

    /// Clears all lower-half PML4 entries (`0..256`) so Ring-3 userspace starts with a clean map.
    pub fn clear_lower_half(&mut self) {
        let pml4 = self.table_mut(self.pml4_phys);
        for entry in pml4.iter_mut().take(256) {
            *entry = 0;
        }
    }

    #[inline]
    fn table_mut(&self, phys: PhysAddr) -> &mut [u64; 512] {
        unsafe { &mut *((self.hhdm_offset + phys.as_u64()) as *mut [u64; 512]) }
    }

    #[inline]
    fn table_ref(&self, phys: PhysAddr) -> &[u64; 512] {
        unsafe { &*((self.hhdm_offset + phys.as_u64()) as *const [u64; 512]) }
    }

    fn encode_flags(flags: PageFlags) -> u64 {
        let mut bits = PTE_PRESENT;
        if flags.writable {
            bits |= PTE_WRITABLE;
        }
        if flags.user {
            bits |= PTE_USER;
        }
        if flags.global {
            bits |= PTE_GLOBAL;
        }
        if !flags.executable {
            bits |= PTE_NO_EXECUTE;
        }
        match flags.mem_type {
            MemoryType::NormalWriteBack => {}
            MemoryType::WriteCombining => bits |= PTE_PWT,
            MemoryType::DeviceMmio => bits |= PTE_PWT | PTE_PCD,
            MemoryType::EncryptedNormal => bits |= SEV_CBIT_MASK.load(Ordering::Relaxed),
        }
        bits
    }

    fn get_or_alloc_table(
        &self,
        table_phys: PhysAddr,
        index: usize,
        user: bool,
        alloc: &mut impl FrameAllocator,
    ) -> Result<PhysAddr, HalError> {
        let mask = Self::phys_addr_mask();
        let entries = self.table_mut(table_phys);
        let entry = entries[index];
        if (entry & PTE_PRESENT) != 0 {
            if (entry & PTE_HUGE) != 0 {
                return Err(HalError::AlreadyMapped);
            }
            if user && (entry & PTE_USER) == 0 {
                entries[index] = entry | PTE_USER;
            }
            Ok(PhysAddr::new(entry & mask))
        } else {
            let next = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes((self.hhdm_offset + next.as_u64()) as *mut u8, 0, 4096);
            }
            let mut tbl_flags = PTE_PRESENT | PTE_WRITABLE | SEV_CBIT_MASK.load(Ordering::Relaxed);
            if user {
                tbl_flags |= PTE_USER;
            }
            entries[index] = (next.as_u64() & mask) | tbl_flags;
            Ok(next)
        }
    }
}

impl PageTable for X86_64PageTable {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        size: PageSize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let v = va.as_u64();
        let p = pa.as_u64();
        let pml4_i = ((v >> 39) & 0x1ff) as usize;
        let pdpt_i = ((v >> 30) & 0x1ff) as usize;
        let pd_i = ((v >> 21) & 0x1ff) as usize;
        let pt_i = ((v >> 12) & 0x1ff) as usize;

        let mask = Self::phys_addr_mask();
        let encoded = Self::encode_flags(flags);
        let pdpt = self.get_or_alloc_table(self.pml4_phys, pml4_i, flags.user, alloc)?;

        match size {
            PageSize::Huge => {
                if (v & 0x3fff_ffff) != 0 || (p & 0x3fff_ffff) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let entries = self.table_mut(pdpt);
                if (entries[pdpt_i] & PTE_PRESENT) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[pdpt_i] = (p & mask & !0x3fff_ffff) | encoded | PTE_HUGE;
            }
            PageSize::Large => {
                if (v & 0x1f_ffff) != 0 || (p & 0x1f_ffff) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let pd = self.get_or_alloc_table(pdpt, pdpt_i, flags.user, alloc)?;
                let entries = self.table_mut(pd);
                if (entries[pd_i] & PTE_PRESENT) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[pd_i] = (p & mask & !0x1f_ffff) | encoded | PTE_HUGE;
            }
            PageSize::Base => {
                if (v & 0xfff) != 0 || (p & 0xfff) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let pd = self.get_or_alloc_table(pdpt, pdpt_i, flags.user, alloc)?;
                let pt = self.get_or_alloc_table(pd, pd_i, flags.user, alloc)?;
                let entries = self.table_mut(pt);
                if (entries[pt_i] & PTE_PRESENT) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[pt_i] = (p & mask) | encoded;
            }
        }
        Self::flush_page_local(va);
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mask = Self::phys_addr_mask();
        let v = va.as_u64();
        let pml4_i = ((v >> 39) & 0x1ff) as usize;
        let pdpt_i = ((v >> 30) & 0x1ff) as usize;
        let pd_i = ((v >> 21) & 0x1ff) as usize;
        let pt_i = ((v >> 12) & 0x1ff) as usize;

        let pml4_e = self.table_ref(self.pml4_phys)[pml4_i];
        if (pml4_e & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        let pdpt_e = self.table_ref(PhysAddr::new(pml4_e & mask))[pdpt_i];
        if (pdpt_e & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        if (pdpt_e & PTE_HUGE) != 0 {
            self.table_mut(PhysAddr::new(pml4_e & mask))[pdpt_i] = 0;
            Self::flush_page_local(va);
            return Ok(PhysAddr::new(pdpt_e & mask & !0x3fff_ffff));
        }
        let pd_e = self.table_ref(PhysAddr::new(pdpt_e & mask))[pd_i];
        if (pd_e & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        if (pd_e & PTE_HUGE) != 0 {
            self.table_mut(PhysAddr::new(pdpt_e & mask))[pd_i] = 0;
            Self::flush_page_local(va);
            return Ok(PhysAddr::new(pd_e & mask & !0x1f_ffff));
        }
        let pt = self.table_mut(PhysAddr::new(pd_e & mask));
        let pt_e = pt[pt_i];
        if (pt_e & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        pt[pt_i] = 0;
        Self::flush_page_local(va);
        Ok(PhysAddr::new(pt_e & mask))
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let mask = Self::phys_addr_mask();
        let v = va.as_u64();
        let pml4_i = ((v >> 39) & 0x1ff) as usize;
        let pdpt_i = ((v >> 30) & 0x1ff) as usize;
        let pd_i = ((v >> 21) & 0x1ff) as usize;
        let pt_i = ((v >> 12) & 0x1ff) as usize;

        let pml4_e = self.table_ref(self.pml4_phys)[pml4_i];
        if (pml4_e & PTE_PRESENT) == 0 {
            return None;
        }
        let pdpt_e = self.table_ref(PhysAddr::new(pml4_e & mask))[pdpt_i];
        if (pdpt_e & PTE_PRESENT) == 0 {
            return None;
        }
        if (pdpt_e & PTE_HUGE) != 0 {
            return Some(PhysAddr::new((pdpt_e & mask & !0x3fff_ffff) | (v & 0x3fff_ffff)));
        }
        let pd_e = self.table_ref(PhysAddr::new(pdpt_e & mask))[pd_i];
        if (pd_e & PTE_PRESENT) == 0 {
            return None;
        }
        if (pd_e & PTE_HUGE) != 0 {
            return Some(PhysAddr::new((pd_e & mask & !0x1f_ffff) | (v & 0x1f_ffff)));
        }
        let pt_e = self.table_ref(PhysAddr::new(pd_e & mask))[pt_i];
        if (pt_e & PTE_PRESENT) == 0 {
            return None;
        }
        Some(PhysAddr::new((pt_e & mask) | (v & 0xfff)))
    }

    fn clone_kernel_half(&self, alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        let new_pml4 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let dst = self.table_mut(new_pml4);
        let src = self.table_ref(self.pml4_phys);
        for i in 0..256 {
            dst[i] = 0;
        }
        for i in 256..512 {
            dst[i] = src[i];
        }
        Ok(Self {
            pml4_phys: new_pml4,
            hhdm_offset: self.hhdm_offset,
        })
    }

    fn activate(&self) {
        #[cfg(target_arch = "x86_64")]
        {
            let cr3 = self.pml4_phys.as_u64() | SEV_CBIT_MASK.load(Ordering::Relaxed);
            unsafe { asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags)) };
        }
    }

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        if self.pml4_phys.as_u64() == 0 {
            return 0;
        }
        let mask = Self::phys_addr_mask();
        #[cfg(target_arch = "x86_64")]
        let is_active = {
            let active_cr3: u64;
            unsafe { asm!("mov {}, cr3", out(reg) active_cr3, options(nomem, nostack, preserves_flags)) };
            (active_cr3 & mask) == self.pml4_phys.as_u64()
        };
        #[cfg(not(target_arch = "x86_64"))]
        let is_active = false;

        let mut reclaimed = 0usize;
        for pml4_i in 0..256 {
            let pml4_e = {
                let pml4 = self.table_mut(self.pml4_phys);
                let e = pml4[pml4_i];
                if (e & PTE_PRESENT) == 0 {
                    continue;
                }
                pml4[pml4_i] = 0;
                e
            };
            let pdpt_phys = PhysAddr::new(pml4_e & mask);
            for pdpt_i in 0..512 {
                let pdpt_e = self.table_ref(pdpt_phys)[pdpt_i];
                if (pdpt_e & PTE_PRESENT) == 0 {
                    continue;
                }
                if (pdpt_e & PTE_HUGE) != 0 {
                    let base = pdpt_e & mask & !0x3fff_ffff;
                    for f in 0..(512u64 * 512u64) {
                        alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                        reclaimed += 1;
                    }
                    continue;
                }
                let pd_phys = PhysAddr::new(pdpt_e & mask);
                for pd_i in 0..512 {
                    let pd_e = self.table_ref(pd_phys)[pd_i];
                    if (pd_e & PTE_PRESENT) == 0 {
                        continue;
                    }
                    if (pd_e & PTE_HUGE) != 0 {
                        let base = pd_e & mask & !0x1f_ffff;
                        for f in 0..512u64 {
                            alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                            reclaimed += 1;
                        }
                        continue;
                    }
                    let pt_phys = PhysAddr::new(pd_e & mask);
                    for pt_i in 0..512 {
                        let pt_e = self.table_ref(pt_phys)[pt_i];
                        if (pt_e & PTE_PRESENT) != 0 {
                            alloc.dealloc_frame(PhysAddr::new(pt_e & mask));
                            reclaimed += 1;
                        }
                    }
                    alloc.dealloc_frame(pt_phys);
                    reclaimed += 1;
                }
                alloc.dealloc_frame(pd_phys);
                reclaimed += 1;
            }
            alloc.dealloc_frame(pdpt_phys);
            reclaimed += 1;
        }

        if is_active {
            Self::flush_all_local();
        } else {
            alloc.dealloc_frame(self.pml4_phys);
            reclaimed += 1;
            self.pml4_phys = PhysAddr::new(0);
        }
        reclaimed
    }

    #[inline]
    fn flush_page_local(va: VirtAddr) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("invlpg [{}]", in(reg) va.as_u64(), options(nostack, preserves_flags));
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = va;
        }
    }

    fn flush_all_local() {
        #[cfg(target_arch = "x86_64")]
        {
            let cr3: u64;
            unsafe {
                asm!(
                    "mov {0}, cr3",
                    "mov cr3, {0}",
                    out(reg) cr3,
                    options(nostack, preserves_flags)
                );
            }
            let _ = cr3;
        }
    }
}

/// Flushes the local TLB and broadcasts a TLB shootdown IPI via the Local APIC ICR to all other CPUs.
pub fn flush_tlb_shootdown_ipi() {
    X86_64PageTable::flush_all_local();
    crate::apic::send_ipi_all_excluding_self(crate::idt::VECTOR_TLB_SHOOTDOWN);
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::boxed::Box;

    #[repr(align(4096))]
    struct PagePool([u8; 4096 * 32]);

    struct PoolAlloc {
        hhdm: u64,
        next_idx: usize,
        max_pages: usize,
        deallocs: usize,
    }

    impl PoolAlloc {
        fn new(buf: &mut PagePool) -> Self {
            let sim_phys = 0x0010_0000u64;
            Self {
                hhdm: (buf.0.as_mut_ptr() as u64).wrapping_sub(sim_phys),
                next_idx: 0,
                max_pages: buf.0.len() / 4096,
                deallocs: 0,
            }
        }
    }

    impl FrameAllocator for PoolAlloc {
        fn alloc_frame(&mut self) -> Option<PhysAddr> {
            if self.next_idx >= self.max_pages {
                return None;
            }
            let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
            self.next_idx += 1;
            Some(PhysAddr::new(pa))
        }
        fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
            if self.next_idx + count > self.max_pages {
                return None;
            }
            let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
            self.next_idx += count;
            Some(PhysAddr::new(pa))
        }
        fn dealloc_frame(&mut self, _frame: PhysAddr) {
            self.deallocs += 1;
        }
    }

    #[test]
    fn reclaim_lower_half_reclaims_1gib_huge_pages() {
        let mut pool = Box::new(PagePool([0u8; 4096 * 32]));
        let mut alloc = PoolAlloc::new(&mut pool);
        let pml4 = alloc.alloc_frame().unwrap();
        let mut pt = X86_64PageTable::from_root_with_hhdm(pml4, alloc.hhdm);

        let va1g = VirtAddr::new(0x0000_0000_4000_0000);
        let pa1g = PhysAddr::new(0x0000_0001_0000_0000);
        pt.map(va1g, pa1g, PageFlags::KERNEL_RW, PageSize::Huge, &mut alloc)
            .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va1g.as_u64() + 0x1234_5678)),
            Some(PhysAddr::new(pa1g.as_u64() + 0x1234_5678))
        );

        let reclaimed = pt.reclaim_lower_half(&mut alloc);
        // 512*512 data frames (262144) + 1 PDPT + 1 PML4 = 262146
        assert_eq!(reclaimed, 512 * 512 + 2);
        assert_eq!(alloc.deallocs, 512 * 512 + 2);
    }
}
