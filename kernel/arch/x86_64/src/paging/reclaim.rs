//! Lower-half user-space 4-level x86_64 page-table teardown and physical frame reclamation.

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::{FrameAllocator, PageTable, PhysAddr, VirtAddr};

use super::{PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE, X86_64PageTable};

impl X86_64PageTable {
    pub(super) fn reclaim_lower_half_impl(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        if self.pml4_phys.as_u64() == 0 {
            return 0;
        }
        let mask = Self::phys_addr_mask();
        #[cfg(target_arch = "x86_64")]
        let is_active = {
            let active_cr3: u64;
            unsafe {
                asm!("mov {}, cr3", out(reg) active_cr3, options(nomem, nostack, preserves_flags))
            };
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

    /// Returns `true` iff `va` maps to a present Ring-3 (`PTE_USER`) writable (`PTE_WRITABLE`) page.
    pub fn is_user_page_writable(&self, va: VirtAddr) -> bool {
        let mask = Self::phys_addr_mask();
        let v = va.as_u64();
        let pml4_e = self.table_ref(self.pml4_phys)[((v >> 39) & 0x1ff) as usize];
        let req_dir = PTE_PRESENT | PTE_USER | PTE_WRITABLE;
        if (pml4_e & req_dir) != req_dir {
            return false;
        }
        let pdpt_e = self.table_ref(PhysAddr::new(pml4_e & mask))[((v >> 30) & 0x1ff) as usize];
        if (pdpt_e & req_dir) != req_dir {
            return false;
        }
        if (pdpt_e & PTE_HUGE) != 0 {
            return true;
        }
        let pd_e = self.table_ref(PhysAddr::new(pdpt_e & mask))[((v >> 21) & 0x1ff) as usize];
        if (pd_e & req_dir) != req_dir {
            return false;
        }
        if (pd_e & PTE_HUGE) != 0 {
            return true;
        }
        let pt_e = self.table_ref(PhysAddr::new(pd_e & mask))[((v >> 12) & 0x1ff) as usize];
        (pt_e & req_dir) == req_dir
    }
}
