//! Lower-half user-space Sv48 page-table teardown and physical frame reclamation.

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use kernel_hal::{FrameAllocator, PageTable, PhysAddr};

#[cfg(target_arch = "riscv64")]
use super::SATP_PPN_MASK;
use super::{MASK_1G, MASK_2M, PTE_V, Riscv64PageTable};

impl Riscv64PageTable {
    pub(super) fn reclaim_lower_half_impl(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        if self.root_phys.as_u64() == 0 {
            return 0;
        }
        #[cfg(target_arch = "riscv64")]
        let is_active = {
            let active_satp: u64;
            unsafe { asm!("csrr {}, satp", out(reg) active_satp, options(nomem, nostack)) };
            ((active_satp & SATP_PPN_MASK) << 12) == self.root_phys.as_u64()
        };
        #[cfg(not(target_arch = "riscv64"))]
        let is_active = false;

        let mut reclaimed = 0usize;
        for l3_i in 0..256 {
            let e3 = {
                let root = self.table_mut(self.root_phys);
                let e = root[l3_i];
                if (e & PTE_V) == 0 {
                    continue;
                }
                root[l3_i] = 0;
                e
            };
            if Self::is_leaf(e3) {
                continue;
            }
            let t2_phys = Self::pte_to_phys(e3);
            for l2_i in 0..512 {
                let e2 = self.table_ref(t2_phys)[l2_i];
                if (e2 & PTE_V) == 0 {
                    continue;
                }
                if Self::is_leaf(e2) {
                    let base = Self::pte_to_phys(e2).as_u64() & !MASK_1G;
                    for f in 0..(512u64 * 512u64) {
                        alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                        reclaimed += 1;
                    }
                    continue;
                }
                let t1_phys = Self::pte_to_phys(e2);
                for l1_i in 0..512 {
                    let e1 = self.table_ref(t1_phys)[l1_i];
                    if (e1 & PTE_V) == 0 {
                        continue;
                    }
                    if Self::is_leaf(e1) {
                        let base = Self::pte_to_phys(e1).as_u64() & !MASK_2M;
                        for f in 0..512u64 {
                            alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                            reclaimed += 1;
                        }
                        continue;
                    }
                    let t0_phys = Self::pte_to_phys(e1);
                    for l0_i in 0..512 {
                        let e0 = self.table_ref(t0_phys)[l0_i];
                        if (e0 & PTE_V) != 0 && Self::is_leaf(e0) {
                            alloc.dealloc_frame(Self::pte_to_phys(e0));
                            reclaimed += 1;
                        }
                    }
                    alloc.dealloc_frame(t0_phys);
                    reclaimed += 1;
                }
                alloc.dealloc_frame(t1_phys);
                reclaimed += 1;
            }
            alloc.dealloc_frame(t2_phys);
            reclaimed += 1;
        }

        if is_active {
            Self::flush_all_local();
        } else {
            alloc.dealloc_frame(self.root_phys);
            reclaimed += 1;
            self.root_phys = PhysAddr::new(0);
        }
        reclaimed
    }
}
