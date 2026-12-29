//! Lower-half `TTBR0_EL1` user-space page-table teardown and physical frame reclamation.

#[cfg(target_os = "none")]
use core::arch::asm;
use kernel_hal::{FrameAllocator, PageTable, PhysAddr};

use super::{Aarch64PageTable, DESC_TABLE_OR_PAGE, DESC_VALID};

impl<const PAGE_SIZE_BYTES: usize> Aarch64PageTable<PAGE_SIZE_BYTES> {
    pub(super) fn reclaim_lower_half_impl(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        if self.ttbr0_phys.as_u64() == 0 {
            return 0;
        }
        #[cfg(target_os = "none")]
        let is_active = {
            let active_ttbr0: u64;
            unsafe { asm!("mrs {}, ttbr0_el1", out(reg) active_ttbr0, options(nomem, nostack)) };
            (active_ttbr0 & Self::ADDR_MASK) == self.ttbr0_phys.as_u64()
        };
        #[cfg(not(target_os = "none"))]
        let is_active = false;

        let mut reclaimed = 0usize;
        if Self::IS_16K {
            for l1_i in 0..Self::ENTRIES {
                let l1_e = {
                    let l1 = self.table_mut(self.ttbr0_phys);
                    let e = l1[l1_i];
                    if (e & DESC_VALID) == 0 {
                        continue;
                    }
                    l1[l1_i] = 0;
                    e
                };
                if (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                    continue;
                }
                let l2_phys = PhysAddr::new(l1_e & Self::ADDR_MASK);
                for l2_i in 0..Self::ENTRIES {
                    let l2_e = self.table_ref(l2_phys)[l2_i];
                    if (l2_e & DESC_VALID) == 0 {
                        continue;
                    }
                    if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                        let base = l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK;
                        for f in 0..(Self::ENTRIES as u64) {
                            alloc.dealloc_frame(PhysAddr::new(
                                base + f * (PAGE_SIZE_BYTES as u64),
                            ));
                            reclaimed += 1;
                        }
                        continue;
                    }
                    let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
                    for l3_i in 0..Self::ENTRIES {
                        let l3_e = self.table_ref(l3_phys)[l3_i];
                        if (l3_e & DESC_VALID) != 0 {
                            alloc.dealloc_frame(PhysAddr::new(l3_e & Self::ADDR_MASK));
                            reclaimed += 1;
                        }
                    }
                    alloc.dealloc_frame(l3_phys);
                    reclaimed += 1;
                }
                alloc.dealloc_frame(l2_phys);
                reclaimed += 1;
            }
        } else {
            for l0_i in 0..Self::ENTRIES {
                let l0_e = {
                    let l0 = self.table_mut(self.ttbr0_phys);
                    let e = l0[l0_i];
                    if (e & DESC_VALID) == 0 {
                        continue;
                    }
                    l0[l0_i] = 0;
                    e
                };
                if (l0_e & DESC_TABLE_OR_PAGE) == 0 {
                    continue;
                }
                let l1_phys = PhysAddr::new(l0_e & Self::ADDR_MASK);
                for l1_i in 0..Self::ENTRIES {
                    let l1_e = self.table_ref(l1_phys)[l1_i];
                    if (l1_e & DESC_VALID) == 0 {
                        continue;
                    }
                    if (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                        let base = l1_e & Self::ADDR_MASK & !Self::HUGE_PAGE_MASK;
                        for f in 0..(512u64 * 512u64) {
                            alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                            reclaimed += 1;
                        }
                        continue;
                    }
                    let l2_phys = PhysAddr::new(l1_e & Self::ADDR_MASK);
                    for l2_i in 0..Self::ENTRIES {
                        let l2_e = self.table_ref(l2_phys)[l2_i];
                        if (l2_e & DESC_VALID) == 0 {
                            continue;
                        }
                        if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                            let base = l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK;
                            for f in 0..512u64 {
                                alloc.dealloc_frame(PhysAddr::new(base + f * 4096));
                                reclaimed += 1;
                            }
                            continue;
                        }
                        let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
                        for l3_i in 0..Self::ENTRIES {
                            let l3_e = self.table_ref(l3_phys)[l3_i];
                            if (l3_e & DESC_VALID) != 0 {
                                alloc.dealloc_frame(PhysAddr::new(l3_e & Self::ADDR_MASK));
                                reclaimed += 1;
                            }
                        }
                        alloc.dealloc_frame(l3_phys);
                        reclaimed += 1;
                    }
                    alloc.dealloc_frame(l2_phys);
                    reclaimed += 1;
                }
                alloc.dealloc_frame(l1_phys);
                reclaimed += 1;
            }
        }

        if is_active {
            Self::flush_all_local();
        } else {
            alloc.dealloc_frame(self.ttbr0_phys);
            reclaimed += 1;
            self.ttbr0_phys = PhysAddr::new(0);
        }
        reclaimed
    }
}
