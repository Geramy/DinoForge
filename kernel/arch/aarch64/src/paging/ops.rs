//! ARM64 4K/16K page-table `map`, `unmap`, `translate`, and `protect_page` implementations.

use kernel_hal::{FrameAllocator, HalError, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

use super::{Aarch64PageTable, DESC_TABLE_OR_PAGE, DESC_VALID};

impl<const PAGE_SIZE_BYTES: usize> Aarch64PageTable<PAGE_SIZE_BYTES> {
    pub(super) fn protect_page_impl(
        &mut self,
        va: VirtAddr,
        flags: PageFlags,
    ) -> Result<(), HalError> {
        let v = va.as_u64();
        let root = self.root_for(va);

        let pa_phys = if Self::IS_16K {
            let (l1_i, l2_i, l3_i) = Self::indices_16k(v);
            let l1_e = self.table_ref(root)[l1_i];
            if (l1_e & DESC_VALID) == 0 || (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l2_e = self.table_ref(PhysAddr::new(l1_e & Self::ADDR_MASK))[l2_i];
            if (l2_e & DESC_VALID) == 0 || (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
            let l3_e = self.table_ref(l3_phys)[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            let pa_phys = l3_e & Self::ADDR_MASK;
            self.table_mut(l3_phys)[l3_i] = 0;
            Self::flush_page_local(va);
            self.table_mut(l3_phys)[l3_i] = pa_phys | Self::encode_leaf_attrs(flags, true);
            pa_phys
        } else {
            let (l0_i, l1_i, l2_i, l3_i) = Self::indices_4k(v);
            let l0_e = self.table_ref(root)[l0_i];
            if (l0_e & DESC_VALID) == 0 || (l0_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l1_e = self.table_ref(PhysAddr::new(l0_e & Self::ADDR_MASK))[l1_i];
            if (l1_e & DESC_VALID) == 0 || (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l2_e = self.table_ref(PhysAddr::new(l1_e & Self::ADDR_MASK))[l2_i];
            if (l2_e & DESC_VALID) == 0 || (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
            let l3_e = self.table_ref(l3_phys)[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            let pa_phys = l3_e & Self::ADDR_MASK;
            self.table_mut(l3_phys)[l3_i] = 0;
            Self::flush_page_local(va);
            self.table_mut(l3_phys)[l3_i] = pa_phys | Self::encode_leaf_attrs(flags, true);
            pa_phys
        };
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("dsb ish; isb", options(nostack));
        }
        Self::flush_page_local(va);
        if flags.executable {
            #[cfg(target_os = "none")]
            crate::arch::clean_dcache_pou_range(
                self.hhdm_offset.wrapping_add(pa_phys),
                PAGE_SIZE_BYTES,
            );
            #[cfg(not(target_os = "none"))]
            let _ = pa_phys;
            Self::flush_icache_all();
        }
        Ok(())
    }

    pub(super) fn map_impl(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        size: PageSize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let v = va.as_u64();
        let p = pa.as_u64();
        let root = self.root_for(va);

        if Self::IS_16K {
            let (l1_i, l2_i, l3_i) = Self::indices_16k(v);
            match size {
                PageSize::Base => {
                    if (v & Self::PAGE_MASK) != 0 || (p & Self::PAGE_MASK) != 0 {
                        return Err(HalError::InvalidAlignment);
                    }
                    let l2 = self.get_or_alloc_table(root, l1_i, alloc)?;
                    let l3 = self.get_or_alloc_table(l2, l2_i, alloc)?;
                    let entries = self.table_mut(l3);
                    if (entries[l3_i] & DESC_VALID) != 0 {
                        return Err(HalError::AlreadyMapped);
                    }
                    entries[l3_i] = (p & Self::ADDR_MASK) | Self::encode_leaf_attrs(flags, true);
                }
                PageSize::Large => {
                    // 32 MiB block at L2 (bits [35:25])
                    if (v & Self::LARGE_PAGE_MASK) != 0 || (p & Self::LARGE_PAGE_MASK) != 0 {
                        return Err(HalError::InvalidAlignment);
                    }
                    let l2 = self.get_or_alloc_table(root, l1_i, alloc)?;
                    let entries = self.table_mut(l2);
                    if (entries[l2_i] & DESC_VALID) != 0 {
                        return Err(HalError::AlreadyMapped);
                    }
                    entries[l2_i] = (p & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK)
                        | Self::encode_leaf_attrs(flags, false);
                }
                PageSize::Huge => return Err(HalError::Unsupported),
            }
        } else {
            let (l0_i, l1_i, l2_i, l3_i) = Self::indices_4k(v);
            match size {
                PageSize::Base => {
                    if (v & Self::PAGE_MASK) != 0 || (p & Self::PAGE_MASK) != 0 {
                        return Err(HalError::InvalidAlignment);
                    }
                    let l1 = self.get_or_alloc_table(root, l0_i, alloc)?;
                    let l2 = self.get_or_alloc_table(l1, l1_i, alloc)?;
                    let l3 = self.get_or_alloc_table(l2, l2_i, alloc)?;
                    let entries = self.table_mut(l3);
                    if (entries[l3_i] & DESC_VALID) != 0 {
                        return Err(HalError::AlreadyMapped);
                    }
                    entries[l3_i] = (p & Self::ADDR_MASK) | Self::encode_leaf_attrs(flags, true);
                }
                PageSize::Large => {
                    // 2 MiB block at L2 (bits [29:21])
                    if (v & Self::LARGE_PAGE_MASK) != 0 || (p & Self::LARGE_PAGE_MASK) != 0 {
                        return Err(HalError::InvalidAlignment);
                    }
                    let l1 = self.get_or_alloc_table(root, l0_i, alloc)?;
                    let l2 = self.get_or_alloc_table(l1, l1_i, alloc)?;
                    let entries = self.table_mut(l2);
                    if (entries[l2_i] & DESC_VALID) != 0 {
                        return Err(HalError::AlreadyMapped);
                    }
                    entries[l2_i] = (p & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK)
                        | Self::encode_leaf_attrs(flags, false);
                }
                PageSize::Huge => {
                    // 1 GiB block at L1 (bits [38:30])
                    if (v & Self::HUGE_PAGE_MASK) != 0 || (p & Self::HUGE_PAGE_MASK) != 0 {
                        return Err(HalError::InvalidAlignment);
                    }
                    let l1 = self.get_or_alloc_table(root, l0_i, alloc)?;
                    let entries = self.table_mut(l1);
                    if (entries[l1_i] & DESC_VALID) != 0 {
                        return Err(HalError::AlreadyMapped);
                    }
                    entries[l1_i] = (p & Self::ADDR_MASK & !Self::HUGE_PAGE_MASK)
                        | Self::encode_leaf_attrs(flags, false);
                }
            }
        }

        Self::flush_page_local(va);
        if flags.executable {
            #[cfg(target_os = "none")]
            {
                let map_bytes = match size {
                    PageSize::Base => PAGE_SIZE_BYTES,
                    PageSize::Large => Self::LARGE_PAGE_SIZE as usize,
                    PageSize::Huge => Self::HUGE_PAGE_SIZE as usize,
                };
                crate::arch::clean_dcache_pou_range(
                    self.hhdm_offset.wrapping_add(p & Self::ADDR_MASK),
                    map_bytes,
                );
            }
            Self::flush_icache_all();
        }
        Ok(())
    }

    pub(super) fn unmap_impl(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let v = va.as_u64();
        let root = self.root_for(va);

        if Self::IS_16K {
            let (l1_i, l2_i, l3_i) = Self::indices_16k(v);
            let l1_e = self.table_ref(root)[l1_i];
            if (l1_e & DESC_VALID) == 0 || (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l2_phys = PhysAddr::new(l1_e & Self::ADDR_MASK);
            let l2_e = self.table_ref(l2_phys)[l2_i];
            if (l2_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                self.table_mut(l2_phys)[l2_i] = 0;
                Self::flush_page_local(va);
                return Ok(PhysAddr::new(
                    l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK,
                ));
            }
            let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
            let l3_e = self.table_ref(l3_phys)[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            self.table_mut(l3_phys)[l3_i] = 0;
            Self::flush_page_local(va);
            Ok(PhysAddr::new(l3_e & Self::ADDR_MASK))
        } else {
            let (l0_i, l1_i, l2_i, l3_i) = Self::indices_4k(v);
            let l0_e = self.table_ref(root)[l0_i];
            if (l0_e & DESC_VALID) == 0 || (l0_e & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::NotMapped);
            }
            let l1_phys = PhysAddr::new(l0_e & Self::ADDR_MASK);
            let l1_e = self.table_ref(l1_phys)[l1_i];
            if (l1_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            if (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                self.table_mut(l1_phys)[l1_i] = 0;
                Self::flush_page_local(va);
                return Ok(PhysAddr::new(
                    l1_e & Self::ADDR_MASK & !Self::HUGE_PAGE_MASK,
                ));
            }
            let l2_phys = PhysAddr::new(l1_e & Self::ADDR_MASK);
            let l2_e = self.table_ref(l2_phys)[l2_i];
            if (l2_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                self.table_mut(l2_phys)[l2_i] = 0;
                Self::flush_page_local(va);
                return Ok(PhysAddr::new(
                    l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK,
                ));
            }
            let l3_phys = PhysAddr::new(l2_e & Self::ADDR_MASK);
            let l3_e = self.table_ref(l3_phys)[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return Err(HalError::NotMapped);
            }
            self.table_mut(l3_phys)[l3_i] = 0;
            Self::flush_page_local(va);
            Ok(PhysAddr::new(l3_e & Self::ADDR_MASK))
        }
    }

    pub(super) fn translate_impl(&self, va: VirtAddr) -> Option<PhysAddr> {
        let v = va.as_u64();
        let root = self.root_for(va);

        if Self::IS_16K {
            let (l1_i, l2_i, l3_i) = Self::indices_16k(v);
            let l1_e = self.table_ref(root)[l1_i];
            if (l1_e & DESC_VALID) == 0 || (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                return None;
            }
            let l2_e = self.table_ref(PhysAddr::new(l1_e & Self::ADDR_MASK))[l2_i];
            if (l2_e & DESC_VALID) == 0 {
                return None;
            }
            if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                return Some(PhysAddr::new(
                    (l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK) | (v & Self::LARGE_PAGE_MASK),
                ));
            }
            let l3_e = self.table_ref(PhysAddr::new(l2_e & Self::ADDR_MASK))[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return None;
            }
            Some(PhysAddr::new(
                (l3_e & Self::ADDR_MASK) | (v & Self::PAGE_MASK),
            ))
        } else {
            let (l0_i, l1_i, l2_i, l3_i) = Self::indices_4k(v);
            let l0_e = self.table_ref(root)[l0_i];
            if (l0_e & DESC_VALID) == 0 || (l0_e & DESC_TABLE_OR_PAGE) == 0 {
                return None;
            }
            let l1_e = self.table_ref(PhysAddr::new(l0_e & Self::ADDR_MASK))[l1_i];
            if (l1_e & DESC_VALID) == 0 {
                return None;
            }
            if (l1_e & DESC_TABLE_OR_PAGE) == 0 {
                return Some(PhysAddr::new(
                    (l1_e & Self::ADDR_MASK & !Self::HUGE_PAGE_MASK) | (v & Self::HUGE_PAGE_MASK),
                ));
            }
            let l2_e = self.table_ref(PhysAddr::new(l1_e & Self::ADDR_MASK))[l2_i];
            if (l2_e & DESC_VALID) == 0 {
                return None;
            }
            if (l2_e & DESC_TABLE_OR_PAGE) == 0 {
                return Some(PhysAddr::new(
                    (l2_e & Self::ADDR_MASK & !Self::LARGE_PAGE_MASK) | (v & Self::LARGE_PAGE_MASK),
                ));
            }
            let l3_e = self.table_ref(PhysAddr::new(l2_e & Self::ADDR_MASK))[l3_i];
            if (l3_e & DESC_VALID) == 0 {
                return None;
            }
            Some(PhysAddr::new(
                (l3_e & Self::ADDR_MASK) | (v & Self::PAGE_MASK),
            ))
        }
    }
}
