//! Arch-neutral 4-level page-table builder (`x86_64`, `aarch64`, `riscv64` Sv48).

pub use crate::hhdm::{classify_chunk_as_device, map_hhdm_and_framebuffer};

/// Logical page-mapping flags translated per [`PageTableDialect`].
pub const PTE_WRITABLE: u64 = 1 << 0;
pub const PTE_NO_EXECUTE: u64 = 1 << 1;
pub const PTE_DEVICE: u64 = 1 << 2;
pub const PTE_WC: u64 = 1 << 3;

const PAGE_SIZE: usize = 4096;

/// Target CPU 4-level paging format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageTableDialect {
    X86_64,
    AArch64,
    Riscv64Sv48,
}

/// Contiguous pre-allocated page-table frame pool with physical-to-host translation.
pub struct FramePool {
    phys_base: u64,
    host_base: *mut u8,
    next_offset: usize,
    total_bytes: usize,
}

impl FramePool {
    /// Creates a frame pool backed by `host_base` representing physical range `[phys_base, ...)`.
    ///
    /// # Safety
    /// `host_base` must point to at least `num_pages * 4096` writable bytes valid for the lifetime
    /// of the [`PageTableBuilder`].
    pub unsafe fn new(phys_base: u64, host_base: *mut u8, num_pages: usize) -> Self {
        Self {
            phys_base,
            host_base,
            next_offset: 0,
            total_bytes: num_pages.saturating_mul(PAGE_SIZE),
        }
    }

    /// Creates an identity-mapped frame pool where `phys_base == host_base as u64`.
    ///
    /// # Safety
    /// `phys_base` must point to at least `num_pages * 4096` identity-mapped writable bytes.
    pub unsafe fn from_identity(phys_base: u64, num_pages: usize) -> Self {
        unsafe { Self::new(phys_base, phys_base as *mut u8, num_pages) }
    }

    pub fn used_pages(&self) -> usize {
        self.next_offset / PAGE_SIZE
    }

    pub fn remaining_pages(&self) -> usize {
        (self.total_bytes.saturating_sub(self.next_offset)) / PAGE_SIZE
    }

    pub fn alloc_zeroed(&mut self) -> Result<u64, &'static str> {
        let end = self
            .next_offset
            .checked_add(PAGE_SIZE)
            .ok_or("page-table frame pool offset overflow")?;
        if end > self.total_bytes {
            return Err("bootloader page-table frame pool exhausted");
        }
        let phys = self.phys_base + self.next_offset as u64;
        unsafe {
            core::ptr::write_bytes(self.host_base.add(self.next_offset), 0, PAGE_SIZE);
        }
        self.next_offset = end;
        Ok(phys)
    }

    fn table_ptr(&self, table_phys: u64) -> Result<*mut u64, &'static str> {
        let rel = table_phys
            .checked_sub(self.phys_base)
            .ok_or("page-table frame below pool base")?;
        let rel_usize = usize::try_from(rel).map_err(|_| "page-table offset overflow")?;
        if rel_usize + PAGE_SIZE > self.total_bytes || (rel_usize & 0xfff) != 0 {
            return Err("page-table frame out of pool bounds");
        }
        Ok(unsafe { self.host_base.add(rel_usize) as *mut u64 })
    }
}

/// Root physical addresses created by [`PageTableBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTableRoots {
    pub primary_root: u64,
    pub secondary_root: u64,
}

/// Arch-neutral 4-level page-table builder (`4 KiB`, `2 MiB`, `1 GiB` mappings + leaf lookup).
pub struct PageTableBuilder {
    dialect: PageTableDialect,
    primary_root: u64,
    secondary_root: u64,
    pool: FramePool,
}

impl PageTableBuilder {
    pub fn new(dialect: PageTableDialect, mut pool: FramePool) -> Result<Self, &'static str> {
        let primary_root = pool.alloc_zeroed()?;
        let secondary_root = match dialect {
            PageTableDialect::AArch64 => pool.alloc_zeroed()?,
            PageTableDialect::X86_64 | PageTableDialect::Riscv64Sv48 => 0,
        };
        Ok(Self {
            dialect,
            primary_root,
            secondary_root,
            pool,
        })
    }

    pub const fn dialect(&self) -> PageTableDialect {
        self.dialect
    }

    pub const fn roots(&self) -> PageTableRoots {
        PageTableRoots {
            primary_root: self.primary_root,
            secondary_root: self.secondary_root,
        }
    }

    fn root_for(&self, va: u64) -> u64 {
        match self.dialect {
            PageTableDialect::AArch64 if (va >> 63) != 0 => self.secondary_root,
            _ => self.primary_root,
        }
    }

    fn read_entry(&self, table_phys: u64, idx: usize) -> Result<u64, &'static str> {
        let ptr = self.pool.table_ptr(table_phys)?;
        Ok(unsafe { *ptr.add(idx) })
    }

    fn write_entry(&mut self, table_phys: u64, idx: usize, val: u64) -> Result<(), &'static str> {
        let ptr = self.pool.table_ptr(table_phys)?;
        unsafe { *ptr.add(idx) = val };
        Ok(())
    }

    fn get_or_create_table(&mut self, table_phys: u64, index: usize) -> Result<u64, &'static str> {
        let entry = self.read_entry(table_phys, index)?;
        match self.dialect {
            PageTableDialect::X86_64 => {
                const PRESENT: u64 = 1 << 0;
                const WRITABLE: u64 = 1 << 1;
                const HUGE: u64 = 1 << 7;
                const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
                if (entry & PRESENT) != 0 {
                    if (entry & HUGE) != 0 {
                        return Err("attempted to descend into x86_64 huge page mapping");
                    }
                    Ok(entry & ADDR_MASK)
                } else {
                    let next = self.pool.alloc_zeroed()?;
                    self.write_entry(table_phys, index, next | PRESENT | WRITABLE)?;
                    Ok(next)
                }
            }
            PageTableDialect::AArch64 => {
                const VALID: u64 = 1 << 0;
                const TABLE: u64 = 1 << 1;
                const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
                if (entry & VALID) != 0 {
                    if (entry & TABLE) == 0 {
                        return Err("attempted to descend into ARM64 block descriptor");
                    }
                    Ok(entry & ADDR_MASK)
                } else {
                    let next = self.pool.alloc_zeroed()?;
                    self.write_entry(table_phys, index, next | VALID | TABLE)?;
                    Ok(next)
                }
            }
            PageTableDialect::Riscv64Sv48 => {
                const PTE_V: u64 = 1 << 0;
                const LEAF_MASK: u64 = (1 << 1) | (1 << 2) | (1 << 3);
                const PPN_MASK: u64 = (1u64 << 44) - 1;
                if (entry & PTE_V) != 0 {
                    if (entry & LEAF_MASK) != 0 {
                        return Err("attempted to descend into RISC-V superpage leaf");
                    }
                    Ok(((entry >> 10) & PPN_MASK) << 12)
                } else {
                    let next = self.pool.alloc_zeroed()?;
                    let pte = (((next >> 12) & PPN_MASK) << 10) | PTE_V;
                    self.write_entry(table_phys, index, pte)?;
                    Ok(next)
                }
            }
        }
    }

    fn encode_leaf(&self, pa: u64, flags: u64, is_4k: bool) -> u64 {
        match self.dialect {
            PageTableDialect::X86_64 => {
                let mut pte = (pa & 0x000f_ffff_ffff_f000) | (1 << 0);
                if (flags & PTE_WRITABLE) != 0 {
                    pte |= 1 << 1;
                }
                if (flags & PTE_WC) != 0 || (flags & PTE_DEVICE) != 0 {
                    pte |= 1 << 3;
                }
                if (flags & PTE_DEVICE) != 0 {
                    pte |= 1 << 4;
                }
                if !is_4k {
                    pte |= 1 << 7;
                }
                if (flags & PTE_NO_EXECUTE) != 0 {
                    pte |= 1 << 63;
                }
                pte
            }
            PageTableDialect::AArch64 => {
                let mut attrs = (1 << 0) | (1 << 10) | (0b11 << 8) | (1 << 54);
                if is_4k {
                    attrs |= 1 << 1;
                }
                if (flags & PTE_WRITABLE) == 0 {
                    attrs |= 0b10 << 6;
                }
                if (flags & PTE_NO_EXECUTE) != 0 {
                    attrs |= 1 << 53;
                }
                if (flags & PTE_DEVICE) != 0 {
                    attrs |= 2 << 2;
                } else if (flags & PTE_WC) != 0 {
                    attrs |= 1 << 2;
                }
                (pa & 0x0000_ffff_ffff_f000) | attrs
            }
            PageTableDialect::Riscv64Sv48 => {
                const PPN_MASK: u64 = (1u64 << 44) - 1;
                let mut pte =
                    (((pa >> 12) & PPN_MASK) << 10) | (1 << 0) | (1 << 1) | (1 << 5) | (1 << 6) | (1 << 7);
                if (flags & PTE_WRITABLE) != 0 {
                    pte |= 1 << 2;
                }
                if (flags & PTE_NO_EXECUTE) == 0 {
                    pte |= 1 << 3;
                }
                if (flags & PTE_DEVICE) != 0 {
                    pte |= 0b10 << 61;
                } else if (flags & PTE_WC) != 0 {
                    pte |= 0b01 << 61;
                }
                pte
            }
        }
    }

    pub fn map_1g(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let root = self.root_for(va);
        let l0_i = ((va >> 39) & 0x1ff) as usize;
        let l1_i = ((va >> 30) & 0x1ff) as usize;
        let l1 = self.get_or_create_table(root, l0_i)?;
        let pte = self.encode_leaf(pa & !0x3fff_ffff, flags, false);
        self.write_entry(l1, l1_i, pte)
    }

    pub fn map_2m(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let root = self.root_for(va);
        let l0_i = ((va >> 39) & 0x1ff) as usize;
        let l1_i = ((va >> 30) & 0x1ff) as usize;
        let l2_i = ((va >> 21) & 0x1ff) as usize;
        let l1 = self.get_or_create_table(root, l0_i)?;
        let l2 = self.get_or_create_table(l1, l1_i)?;
        let pte = self.encode_leaf(pa & !0x1f_ffff, flags, false);
        self.write_entry(l2, l2_i, pte)
    }

    pub fn map_4k(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let root = self.root_for(va);
        let l0_i = ((va >> 39) & 0x1ff) as usize;
        let l1_i = ((va >> 30) & 0x1ff) as usize;
        let l2_i = ((va >> 21) & 0x1ff) as usize;
        let l3_i = ((va >> 12) & 0x1ff) as usize;
        let l1 = self.get_or_create_table(root, l0_i)?;
        let l2 = self.get_or_create_table(l1, l1_i)?;
        let l3 = self.get_or_create_table(l2, l2_i)?;
        let pte = self.encode_leaf(pa & !0xfff, flags, true);
        self.write_entry(l3, l3_i, pte)
    }

    /// Walks the page tables for `va`, returning `(physical_address, raw_pte)` if mapped.
    pub fn lookup_leaf(&self, va: u64) -> Result<Option<(u64, u64)>, &'static str> {
        let root = self.root_for(va);
        let indices = [
            ((va >> 39) & 0x1ff) as usize,
            ((va >> 30) & 0x1ff) as usize,
            ((va >> 21) & 0x1ff) as usize,
            ((va >> 12) & 0x1ff) as usize,
        ];
        let masks = [0x7f_ffff_ffffu64, 0x3fff_ffffu64, 0x1f_ffffu64, 0xfffu64];

        let mut table = root;
        for level in 0..4 {
            let entry = self.read_entry(table, indices[level])?;
            let (present, is_leaf, next_pa) = self.decode_entry(entry, level == 3);
            if !present {
                return Ok(None);
            }
            if is_leaf {
                let offset_mask = masks[level];
                let pa = (next_pa & !offset_mask) | (va & offset_mask);
                return Ok(Some((pa, entry)));
            }
            table = next_pa;
        }
        Ok(None)
    }

    fn decode_entry(&self, entry: u64, is_last_level: bool) -> (bool, bool, u64) {
        match self.dialect {
            PageTableDialect::X86_64 => {
                let present = (entry & 1) != 0;
                let leaf = is_last_level || (entry & (1 << 7)) != 0;
                (present, leaf, entry & 0x000f_ffff_ffff_f000)
            }
            PageTableDialect::AArch64 => {
                let valid = (entry & 1) != 0;
                let leaf = is_last_level || (entry & (1 << 1)) == 0;
                (valid, leaf, entry & 0x0000_ffff_ffff_f000)
            }
            PageTableDialect::Riscv64Sv48 => {
                const PPN_MASK: u64 = (1u64 << 44) - 1;
                let valid = (entry & 1) != 0;
                let leaf = (entry & ((1 << 1) | (1 << 2) | (1 << 3))) != 0;
                let pa = ((entry >> 10) & PPN_MASK) << 12;
                (valid, leaf, pa)
            }
        }
    }
}
