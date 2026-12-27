#[cfg(target_os = "none")]
use core::arch::asm;
use kernel_hal::{
    FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
const ATTR_AF: u64 = 1 << 10;
const ATTR_SH_INNER: u64 = 0b11 << 8;
const ATTR_AP_RW_EL1: u64 = 0b00 << 6;
const ATTR_AP_RO_EL1: u64 = 0b10 << 6;
const ATTR_AP_RW_EL0: u64 = 0b01 << 6;
const ATTR_AP_RO_EL0: u64 = 0b11 << 6;
const ATTR_PXN: u64 = 1 << 53;
const ATTR_UXN: u64 = 1 << 54;

const MAIR_IDX_NORMAL: u64 = 0 << 2;
const MAIR_IDX_WC: u64 = 1 << 2;
const MAIR_IDX_DEVICE: u64 = 2 << 2;

/// Split-root ARM64 page table (`TTBR0_EL1` for lower-half EL0 user space, `TTBR1_EL1` for
/// higher-half EL1 kernel space) parameterized by compile-time base granule:
/// - `4096` (4 KiB): 4-level 48-bit VA, 512 entries/table (9-bit indices), 2 MiB `Large` & 1 GiB `Huge` blocks.
/// - `16384` (16 KiB Apple Silicon): 3-level 47-bit VA (L1->L2->L3), 2048 entries/table (11-bit indices),
///   32 MiB `Large` blocks.
pub struct Aarch64PageTable<const PAGE_SIZE_BYTES: usize = 4096> {
    ttbr0_phys: PhysAddr,
    ttbr1_phys: PhysAddr,
    hhdm_offset: u64,
}

impl<const PAGE_SIZE_BYTES: usize> Aarch64PageTable<PAGE_SIZE_BYTES> {
    pub const IS_16K: bool = PAGE_SIZE_BYTES == 16384;
    pub const ENTRIES: usize = if Self::IS_16K { 2048 } else { 512 };
    pub const PAGE_MASK: u64 = (PAGE_SIZE_BYTES as u64) - 1;
    pub const ADDR_MASK: u64 = if Self::IS_16K {
        0x0000_ffff_ffff_c000
    } else {
        0x0000_ffff_ffff_f000
    };
    /// Large block size: 32 MiB for 16 KiB granule, 2 MiB for 4 KiB granule.
    pub const LARGE_PAGE_SIZE: u64 = if Self::IS_16K { 1 << 25 } else { 1 << 21 };
    pub const LARGE_PAGE_MASK: u64 = Self::LARGE_PAGE_SIZE - 1;
    /// Huge block size: 1 GiB for 4 KiB granule (L1 block).
    pub const HUGE_PAGE_SIZE: u64 = 1 << 30;
    pub const HUGE_PAGE_MASK: u64 = Self::HUGE_PAGE_SIZE - 1;

    /// Constructs a page table handle from explicit physical roots and HHDM offset.
    pub const fn from_roots_with_hhdm(
        ttbr0_phys: PhysAddr,
        ttbr1_phys: PhysAddr,
        hhdm_offset: u64,
    ) -> Self {
        Self {
            ttbr0_phys,
            ttbr1_phys,
            hhdm_offset,
        }
    }

    pub fn from_active() -> Self {
        #[cfg(target_os = "none")]
        {
            let ttbr0: u64;
            let ttbr1: u64;
            unsafe {
                asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack));
                asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
            }
            Self {
                ttbr0_phys: PhysAddr::new(ttbr0 & Self::ADDR_MASK),
                ttbr1_phys: PhysAddr::new(ttbr1 & Self::ADDR_MASK),
                hhdm_offset: HHDM_OFFSET,
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            Self {
                ttbr0_phys: PhysAddr::new(0),
                ttbr1_phys: PhysAddr::new(0),
                hhdm_offset: HHDM_OFFSET,
            }
        }
    }

    pub const fn ttbr0_phys(&self) -> PhysAddr {
        self.ttbr0_phys
    }

    pub const fn ttbr1_phys(&self) -> PhysAddr {
        self.ttbr1_phys
    }

    #[inline]
    fn root_for(&self, va: VirtAddr) -> PhysAddr {
        if (va.as_u64() >> 63) != 0 {
            self.ttbr1_phys
        } else {
            self.ttbr0_phys
        }
    }

    #[inline]
    fn table_mut(&self, phys: PhysAddr) -> &mut [u64] {
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.hhdm_offset + phys.as_u64()) as *mut u64,
                Self::ENTRIES,
            )
        }
    }

    #[inline]
    fn table_ref(&self, phys: PhysAddr) -> &[u64] {
        unsafe {
            core::slice::from_raw_parts(
                (self.hhdm_offset + phys.as_u64()) as *const u64,
                Self::ENTRIES,
            )
        }
    }

    /// Zeroes all root entries of `TTBR0_EL1` so EL0 userspace starts with a spotless lower half.
    pub fn clear_lower_half(&mut self) {
        let root = self.table_mut(self.ttbr0_phys);
        for entry in root.iter_mut() {
            *entry = 0;
        }
        Self::flush_all_local();
    }

    fn encode_leaf_attrs(flags: PageFlags, is_l3_page: bool) -> u64 {
        let mut bits = DESC_VALID | ATTR_AF | ATTR_SH_INNER;
        if is_l3_page {
            bits |= DESC_TABLE_OR_PAGE;
        }
        bits |= match (flags.user, flags.writable) {
            (false, true) => ATTR_AP_RW_EL1,
            (false, false) => ATTR_AP_RO_EL1,
            (true, true) => ATTR_AP_RW_EL0,
            (true, false) => ATTR_AP_RO_EL0,
        };
        if !flags.executable {
            bits |= ATTR_PXN | ATTR_UXN;
        } else if flags.user {
            bits |= ATTR_PXN;
        } else {
            bits |= ATTR_UXN;
        }
        bits |= match flags.mem_type {
            MemoryType::NormalWriteBack | MemoryType::EncryptedNormal => MAIR_IDX_NORMAL,
            MemoryType::WriteCombining => MAIR_IDX_WC,
            MemoryType::DeviceMmio => MAIR_IDX_DEVICE,
        };
        bits
    }

    fn get_or_alloc_table(
        &self,
        table_phys: PhysAddr,
        index: usize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<PhysAddr, HalError> {
        let entries = self.table_mut(table_phys);
        let entry = entries[index];
        if (entry & DESC_VALID) != 0 {
            if (entry & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::AlreadyMapped);
            }
            Ok(PhysAddr::new(entry & Self::ADDR_MASK))
        } else {
            let next = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    (self.hhdm_offset + next.as_u64()) as *mut u8,
                    0,
                    PAGE_SIZE_BYTES,
                );
            }
            entries[index] = (next.as_u64() & Self::ADDR_MASK) | DESC_VALID | DESC_TABLE_OR_PAGE;
            Ok(next)
        }
    }

    #[inline]
    fn indices_4k(v: u64) -> (usize, usize, usize, usize) {
        (
            ((v >> 39) & 0x1ff) as usize,
            ((v >> 30) & 0x1ff) as usize,
            ((v >> 21) & 0x1ff) as usize,
            ((v >> 12) & 0x1ff) as usize,
        )
    }

    /// 3-level 47-bit VA indices for 16 KiB Apple Silicon granule (L1: [46:36], L2: [35:25], L3: [24:14]).
    #[inline]
    fn indices_16k(v: u64) -> (usize, usize, usize) {
        (
            ((v >> 36) & 0x7ff) as usize,
            ((v >> 25) & 0x7ff) as usize,
            ((v >> 14) & 0x7ff) as usize,
        )
    }
}

impl<const PAGE_SIZE_BYTES: usize> PageTable for Aarch64PageTable<PAGE_SIZE_BYTES> {
    const LEVELS: usize = if PAGE_SIZE_BYTES == 16384 { 3 } else { 4 };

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
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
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

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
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

    fn clone_kernel_half(&self, alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        let new_ttbr0 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        unsafe {
            core::ptr::write_bytes(
                (self.hhdm_offset + new_ttbr0.as_u64()) as *mut u8,
                0,
                PAGE_SIZE_BYTES,
            );
        }
        Ok(Self {
            ttbr0_phys: new_ttbr0,
            ttbr1_phys: self.ttbr1_phys,
            hhdm_offset: self.hhdm_offset,
        })
    }

    fn activate(&self) {
        #[cfg(target_os = "none")]
        unsafe {
            asm!(
                "msr ttbr0_el1, {t0}",
                "msr ttbr1_el1, {t1}",
                "dsb ish",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                t0 = in(reg) self.ttbr0_phys.as_u64(),
                t1 = in(reg) self.ttbr1_phys.as_u64(),
                options(nostack)
            );
        }
    }

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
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

    fn flush_page_local(va: VirtAddr) {
        #[cfg(target_os = "none")]
        {
            let page_num = va.as_u64() >> 12;
            unsafe {
                asm!(
                    "dsb ishst",
                    "tlbi vaae1is, {}",
                    "dsb ish",
                    "isb",
                    in(reg) page_num,
                    options(nostack)
                );
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = va;
        }
    }

    fn flush_all_local() {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("dsb ish; tlbi vmalle1is; dsb ish; isb", options(nostack));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::boxed::Box;
    use std::vec;

    #[repr(align(16384))]
    struct AlignedPool([u8; 16384 * 16]);

    struct PoolAlloc {
        base_ptr: u64,
        page_size: usize,
        next_idx: usize,
        max_pages: usize,
        dealloc_count: usize,
    }

    impl PoolAlloc {
        fn new(buf: &mut AlignedPool, page_size: usize) -> Self {
            let max_pages = buf.0.len() / page_size;
            // Start simulated physical addresses at 0x10_0000 so root phys is never 0
            let sim_phys_base = 0x0010_0000u64;
            Self {
                base_ptr: (buf.0.as_mut_ptr() as u64).wrapping_sub(sim_phys_base),
                page_size,
                next_idx: 0,
                max_pages,
                dealloc_count: 0,
            }
        }
    }

    impl FrameAllocator for PoolAlloc {
        fn alloc_frame(&mut self) -> Option<PhysAddr> {
            if self.next_idx >= self.max_pages {
                return None;
            }
            let pa = 0x0010_0000u64 + (self.next_idx * self.page_size) as u64;
            self.next_idx += 1;
            Some(PhysAddr::new(pa))
        }

        fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
            if self.next_idx + count > self.max_pages {
                return None;
            }
            let pa = 0x0010_0000u64 + (self.next_idx * self.page_size) as u64;
            self.next_idx += count;
            Some(PhysAddr::new(pa))
        }

        fn dealloc_frame(&mut self, _frame: PhysAddr) {
            self.dealloc_count += 1;
        }
    }

    #[test]
    fn aarch64_4k_granule_base_large_and_huge_mappings() {
        let mut pool = Box::new(AlignedPool([0u8; 16384 * 16]));
        let mut alloc = PoolAlloc::new(&mut pool, 4096);
        let ttbr0 = alloc.alloc_frame().unwrap();
        let ttbr1 = alloc.alloc_frame().unwrap();
        let mut pt = Aarch64PageTable::<4096>::from_roots_with_hhdm(ttbr0, ttbr1, alloc.base_ptr);
        assert_eq!(Aarch64PageTable::<4096>::LEVELS, 4);

        // 4 KiB Base page
        let va4k = VirtAddr::new(0x0000_0000_0040_1000);
        let pa4k = PhysAddr::new(0x0000_0000_8001_2000);
        pt.map(va4k, pa4k, PageFlags::KERNEL_RW, PageSize::Base, &mut alloc)
            .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va4k.as_u64() + 0x345)),
            Some(PhysAddr::new(pa4k.as_u64() + 0x345))
        );

        // 2 MiB Large block
        let va2m = VirtAddr::new(0x0000_0000_0080_0000);
        let pa2m = PhysAddr::new(0x0000_0000_9020_0000);
        pt.map(
            va2m,
            pa2m,
            PageFlags::KERNEL_RW,
            PageSize::Large,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va2m.as_u64() + 0x12_3456)),
            Some(PhysAddr::new(pa2m.as_u64() + 0x12_3456))
        );

        // Unaligned 2 MiB must fail
        assert_eq!(
            pt.map(
                VirtAddr::new(0x0000_0000_0080_1000),
                pa2m,
                PageFlags::KERNEL_RW,
                PageSize::Large,
                &mut alloc
            ),
            Err(HalError::InvalidAlignment)
        );

        // 1 GiB Huge block in TTBR1 higher half
        let va1g = VirtAddr::new(0xffff_8000_4000_0000);
        let pa1g = PhysAddr::new(0x0000_0000_4000_0000);
        pt.map(va1g, pa1g, PageFlags::KERNEL_RW, PageSize::Huge, &mut alloc)
            .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va1g.as_u64() + 0x1234_5678)),
            Some(PhysAddr::new(pa1g.as_u64() + 0x1234_5678))
        );

        assert_eq!(pt.unmap(va2m), Ok(pa2m));
        assert_eq!(pt.translate(va2m), None);
        assert_eq!(pt.unmap(va4k), Ok(pa4k));
        assert_eq!(pt.translate(va4k), None);
        let _ = vec![0u8; 1];
    }

    #[test]
    fn aarch64_16k_apple_silicon_granule_base_and_32m_large_mappings() {
        let mut pool = Box::new(AlignedPool([0u8; 16384 * 16]));
        let mut alloc = PoolAlloc::new(&mut pool, 16384);
        let ttbr0 = alloc.alloc_frame().unwrap();
        let ttbr1 = alloc.alloc_frame().unwrap();
        let mut pt = Aarch64PageTable::<16384>::from_roots_with_hhdm(ttbr0, ttbr1, alloc.base_ptr);
        assert_eq!(Aarch64PageTable::<16384>::LEVELS, 3);
        assert_eq!(Aarch64PageTable::<16384>::ENTRIES, 2048);

        // 16 KiB Base page
        let va16k = VirtAddr::new(0x0000_0010_0004_0000);
        let pa16k = PhysAddr::new(0x0000_0008_0008_4000);
        pt.map(
            va16k,
            pa16k,
            PageFlags::KERNEL_RW,
            PageSize::Base,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va16k.as_u64() + 0x3ABC)),
            Some(PhysAddr::new(pa16k.as_u64() + 0x3ABC))
        );

        // 4 KiB-aligned (but NOT 16 KiB-aligned) must fail
        assert_eq!(
            pt.map(
                VirtAddr::new(0x0000_0010_0004_1000),
                pa16k,
                PageFlags::KERNEL_RW,
                PageSize::Base,
                &mut alloc
            ),
            Err(HalError::InvalidAlignment)
        );

        // 32 MiB Large block at L2
        let va32m = VirtAddr::new(0x0000_0020_0200_0000);
        let pa32m = PhysAddr::new(0x0000_0001_0200_0000);
        pt.map(
            va32m,
            pa32m,
            PageFlags::KERNEL_RW,
            PageSize::Large,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            pt.translate(VirtAddr::new(va32m.as_u64() + 0x01AB_CDEF)),
            Some(PhysAddr::new(pa32m.as_u64() + 0x01AB_CDEF))
        );

        // Reclaim lower half frees both 32 MiB block (2048 frames) + 16K page + intermediate tables
        let reclaimed = pt.reclaim_lower_half(&mut alloc);
        assert!(reclaimed >= 2048 + 1 + 3);
    }
}
