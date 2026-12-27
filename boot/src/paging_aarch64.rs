use core::arch::asm;

pub const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 1 << 1;
const DESC_PAGE: u64 = 1 << 1;
const ATTR_AF: u64 = 1 << 10;
const ATTR_SH_INNER: u64 = 0b11 << 8;
const ATTR_AP_RW_EL1: u64 = 0b00 << 6;
const ATTR_AP_RO_EL1: u64 = 0b10 << 6;
const ATTR_PXN: u64 = 1 << 53;
const ATTR_UXN: u64 = 1 << 54;

pub const MAIR_IDX_NORMAL: u64 = 0 << 2;
pub const MAIR_IDX_WC: u64 = 1 << 2;
pub const MAIR_IDX_DEVICE: u64 = 2 << 2;

pub const PTE_WRITABLE: u64 = 1 << 0;
pub const PTE_NO_EXECUTE: u64 = 1 << 1;
pub const PTE_DEVICE: u64 = 1 << 2;
pub const PTE_WC: u64 = 1 << 3;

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
            return Err("aarch64 bootloader page-table pool exhausted");
        }
        let phys = self.next_phys;
        self.next_phys += 4096;
        unsafe { core::ptr::write_bytes(phys as *mut u8, 0, 4096) };
        Ok(phys)
    }
}

pub struct PageTableBuilder {
    pub ttbr0_phys: u64,
    pub ttbr1_phys: u64,
    pool: FramePool,
}

impl PageTableBuilder {
    pub fn new(mut pool: FramePool) -> Result<Self, &'static str> {
        let ttbr0_phys = pool.alloc_zeroed()?;
        let ttbr1_phys = pool.alloc_zeroed()?;
        Ok(Self {
            ttbr0_phys,
            ttbr1_phys,
            pool,
        })
    }

    fn root_for(&self, va: u64) -> u64 {
        if (va >> 63) != 0 {
            self.ttbr1_phys
        } else {
            self.ttbr0_phys
        }
    }

    fn get_or_create(&mut self, table_phys: u64, index: usize) -> Result<u64, &'static str> {
        let entries = unsafe { core::slice::from_raw_parts_mut(table_phys as *mut u64, 512) };
        let entry = entries[index];
        if (entry & DESC_VALID) != 0 {
            if (entry & DESC_TABLE) == 0 {
                return Err("attempted to descend into ARM64 block descriptor");
            }
            Ok(entry & ADDR_MASK)
        } else {
            let next = self.pool.alloc_zeroed()?;
            entries[index] = next | DESC_VALID | DESC_TABLE;
            Ok(next)
        }
    }

    fn encode_attrs(flags: u64) -> u64 {
        let mut attrs = DESC_VALID | ATTR_AF | ATTR_SH_INNER | ATTR_UXN;
        if (flags & PTE_WRITABLE) != 0 {
            attrs |= ATTR_AP_RW_EL1;
        } else {
            attrs |= ATTR_AP_RO_EL1;
        }
        if (flags & PTE_NO_EXECUTE) != 0 {
            attrs |= ATTR_PXN;
        }
        if (flags & PTE_DEVICE) != 0 {
            attrs |= MAIR_IDX_DEVICE;
        } else if (flags & PTE_WC) != 0 {
            attrs |= MAIR_IDX_WC;
        } else {
            attrs |= MAIR_IDX_NORMAL;
        }
        attrs
    }

    pub fn map_2m(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let root = self.root_for(va);
        let l0_i = ((va >> 39) & 0x1ff) as usize;
        let l1_i = ((va >> 30) & 0x1ff) as usize;
        let l2_i = ((va >> 21) & 0x1ff) as usize;

        let l1 = self.get_or_create(root, l0_i)?;
        let l2 = self.get_or_create(l1, l1_i)?;
        let entries = unsafe { core::slice::from_raw_parts_mut(l2 as *mut u64, 512) };
        // L2 block descriptor has bit 1 = 0
        entries[l2_i] = (pa & !0x1f_ffff) | Self::encode_attrs(flags);
        Ok(())
    }

    pub fn map_4k(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let root = self.root_for(va);
        let l0_i = ((va >> 39) & 0x1ff) as usize;
        let l1_i = ((va >> 30) & 0x1ff) as usize;
        let l2_i = ((va >> 21) & 0x1ff) as usize;
        let l3_i = ((va >> 12) & 0x1ff) as usize;

        let l1 = self.get_or_create(root, l0_i)?;
        let l2 = self.get_or_create(l1, l1_i)?;
        let l3 = self.get_or_create(l2, l2_i)?;
        let entries = unsafe { core::slice::from_raw_parts_mut(l3 as *mut u64, 512) };
        entries[l3_i] = (pa & ADDR_MASK) | Self::encode_attrs(flags) | DESC_PAGE;
        Ok(())
    }
}

/// Installs MAIR_EL1, TCR_EL1 (48-bit VA, 4K granule), TTBR0_EL1, TTBR1_EL1, enables FP/NEON,
/// switches to the higher-half stack, and branches to `_start(boot_info_virt)`.
pub unsafe fn jump_to_kernel(
    ttbr0_phys: u64,
    ttbr1_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
) -> ! {
    // MAIR_EL1: idx0=0xFF (Normal WB), idx1=0x44 (NC/WC), idx2=0x00 (Device-nGnRnE)
    let mair: u64 = 0x0000_0000_0000_44FF;
    // TCR_EL1: T0SZ=16, T1SZ=16, TG0=4K(0), TG1=4K(2), SH0/1=Inner(3), IRGN/ORGN=WB-WA(1), IPS=48b(5)
    let tcr: u64 = 16
        | (1 << 8)
        | (1 << 10)
        | (3 << 12)
        | (16 << 16)
        | (1 << 24)
        | (1 << 26)
        | (3 << 28)
        | (2 << 30)
        | (5 << 32);

    unsafe {
        asm!(
            "msr daifset, #0xf",
            // Enable FP/NEON/SIMD in EL1/EL0
            "mrs x9, cpacr_el1",
            "orr x9, x9, #(3 << 20)",
            "msr cpacr_el1, x9",
            "isb",
            // Disable MMU briefly (identity-mapped trampoline, zero RAM accesses)
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "msr sctlr_el1, x9",
            "isb",
            // Install MAIR, TCR, TTBR0, TTBR1 and invalidate all TLBs
            "msr mair_el1, x20",
            "msr tcr_el1, x21",
            "msr ttbr0_el1, x22",
            "msr ttbr1_el1, x23",
            "dsb sy",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            // Re-enable MMU + I/D caches
            "mrs x9, sctlr_el1",
            "orr x9, x9, #1",
            "orr x9, x9, #(1 << 2)",
            "orr x9, x9, #(1 << 12)",
            "msr sctlr_el1, x9",
            "dsb sy",
            "isb",
            // Switch to higher-half stack and jump into kernel _start(x0 = boot_info_virt)
            "mov sp, x24",
            "mov x0, x25",
            "br x26",
            in("x20") mair,
            in("x21") tcr,
            in("x22") ttbr0_phys,
            in("x23") ttbr1_phys,
            in("x24") stack_top_virt & !15,
            in("x25") boot_info_virt,
            in("x26") entry_virt,
            options(noreturn)
        );
    }
}
