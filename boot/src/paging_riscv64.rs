//! RISC-V 64-bit Sv48 4-level page-table builder for the DinoForgeOS bootloader.
//! Mirrors `paging_x86_64.rs` and `paging_aarch64.rs` with 4 KiB pages, 2 MiB megapages,
//! 1 GiB gigapages, and Svpbmt memory type encoding (`NC` / `IO`).

#[cfg(target_arch = "riscv64")]
use core::arch::asm;

pub const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

#[cfg(target_arch = "riscv64")]
const SATP_MODE_SV48: u64 = 9 << 60;
const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;

const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_G: u64 = 1 << 5;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;
const PTE_LEAF_MASK: u64 = PTE_R | PTE_W | PTE_X;

const PTE_PBMT_NC: u64 = 0b01 << 61;
const PTE_PBMT_IO: u64 = 0b10 << 61;

/// Logical mapping flags matching `boot/src/main.rs`.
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
            return Err("riscv64 bootloader page-table pool exhausted");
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
    pub root_phys: u64,
    pool: FramePool,
}

impl PageTableBuilder {
    pub fn new(mut pool: FramePool) -> Result<Self, &'static str> {
        let root_phys = pool.alloc_zeroed()?;
        Ok(Self { root_phys, pool })
    }

    #[inline]
    fn pte_to_phys(pte: u64) -> u64 {
        ((pte >> 10) & SATP_PPN_MASK) << 12
    }

    fn get_or_create_table(
        &mut self,
        table_phys: u64,
        index: usize,
    ) -> Result<u64, &'static str> {
        let entries = unsafe { core::slice::from_raw_parts_mut(table_phys as *mut u64, 512) };
        let entry = entries[index];
        if (entry & PTE_V) != 0 {
            if (entry & PTE_LEAF_MASK) != 0 {
                return Err("attempted to descend into RISC-V superpage leaf");
            }
            Ok(Self::pte_to_phys(entry))
        } else {
            let next = self.pool.alloc_zeroed()?;
            entries[index] = (((next >> 12) & SATP_PPN_MASK) << 10) | PTE_V;
            Ok(next)
        }
    }

    #[inline]
    fn encode_leaf(pa: u64, flags: u64) -> u64 {
        let mut pte = (((pa >> 12) & SATP_PPN_MASK) << 10) | PTE_V | PTE_R | PTE_A | PTE_D | PTE_G;
        if (flags & PTE_WRITABLE) != 0 {
            pte |= PTE_W;
        }
        if (flags & PTE_NO_EXECUTE) == 0 {
            pte |= PTE_X;
        }
        if (flags & PTE_DEVICE) != 0 {
            pte |= PTE_PBMT_IO;
        } else if (flags & PTE_WC) != 0 {
            pte |= PTE_PBMT_NC;
        }
        pte
    }

    #[allow(dead_code)]
    pub fn map_1g(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let l3 = ((va >> 39) & 0x1ff) as usize;
        let l2 = ((va >> 30) & 0x1ff) as usize;

        let t2 = self.get_or_create_table(self.root_phys, l3)?;
        let entries = unsafe { core::slice::from_raw_parts_mut(t2 as *mut u64, 512) };
        entries[l2] = Self::encode_leaf(pa & !0x3fff_ffff, flags);
        Ok(())
    }

    pub fn map_2m(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let l3 = ((va >> 39) & 0x1ff) as usize;
        let l2 = ((va >> 30) & 0x1ff) as usize;
        let l1 = ((va >> 21) & 0x1ff) as usize;

        let t2 = self.get_or_create_table(self.root_phys, l3)?;
        let t1 = self.get_or_create_table(t2, l2)?;
        let entries = unsafe { core::slice::from_raw_parts_mut(t1 as *mut u64, 512) };
        entries[l1] = Self::encode_leaf(pa & !0x1f_ffff, flags);
        Ok(())
    }

    pub fn map_4k(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), &'static str> {
        let l3 = ((va >> 39) & 0x1ff) as usize;
        let l2 = ((va >> 30) & 0x1ff) as usize;
        let l1 = ((va >> 21) & 0x1ff) as usize;
        let l0 = ((va >> 12) & 0x1ff) as usize;

        let t2 = self.get_or_create_table(self.root_phys, l3)?;
        let t1 = self.get_or_create_table(t2, l2)?;
        let t0 = self.get_or_create_table(t1, l1)?;
        let entries = unsafe { core::slice::from_raw_parts_mut(t0 as *mut u64, 512) };
        entries[l0] = Self::encode_leaf(pa & !0xfff, flags);
        Ok(())
    }

    #[cfg(test)]
    pub fn lookup_leaf(&self, va: u64) -> Option<(u64, u64)> {
        let l3 = ((va >> 39) & 0x1ff) as usize;
        let l2 = ((va >> 30) & 0x1ff) as usize;
        let l1 = ((va >> 21) & 0x1ff) as usize;
        let l0 = ((va >> 12) & 0x1ff) as usize;

        let e3 = unsafe { core::slice::from_raw_parts(self.root_phys as *const u64, 512) }[l3];
        if (e3 & PTE_V) == 0 {
            return None;
        }
        if (e3 & PTE_LEAF_MASK) != 0 {
            return Some(((Self::pte_to_phys(e3) & !0x7f_ffff_ffff) | (va & 0x7f_ffff_ffff), e3));
        }
        let e2 = unsafe { core::slice::from_raw_parts(Self::pte_to_phys(e3) as *const u64, 512) }[l2];
        if (e2 & PTE_V) == 0 {
            return None;
        }
        if (e2 & PTE_LEAF_MASK) != 0 {
            return Some(((Self::pte_to_phys(e2) & !0x3fff_ffff) | (va & 0x3fff_ffff), e2));
        }
        let e1 = unsafe { core::slice::from_raw_parts(Self::pte_to_phys(e2) as *const u64, 512) }[l1];
        if (e1 & PTE_V) == 0 {
            return None;
        }
        if (e1 & PTE_LEAF_MASK) != 0 {
            return Some(((Self::pte_to_phys(e1) & !0x1f_ffff) | (va & 0x1f_ffff), e1));
        }
        let e0 = unsafe { core::slice::from_raw_parts(Self::pte_to_phys(e1) as *const u64, 512) }[l0];
        if (e0 & PTE_V) == 0 {
            return None;
        }
        Some((Self::pte_to_phys(e0) | (va & 0xfff), e0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct BootPool([u8; 4096 * 16]);

    #[test]
    fn riscv64_boot_sv48_builder_maps_4k_2m_1g_and_svpbmt() {
        let mut mem = std::boxed::Box::new(BootPool([0u8; 4096 * 16]));
        let base = mem.0.as_mut_ptr() as u64;
        let mut pt = PageTableBuilder::new(FramePool::new(base, 16)).unwrap();

        pt.map_4k(0xffff_ffff_8000_1000, 0x8020_1000, PTE_WRITABLE | PTE_NO_EXECUTE)
            .unwrap();
        let (pa4k, pte4k) = pt.lookup_leaf(0xffff_ffff_8000_1234).unwrap();
        assert_eq!(pa4k, 0x8020_1234);
        assert_ne!(pte4k & PTE_W, 0);
        assert_eq!(pte4k & PTE_X, 0);

        pt.map_2m(HHDM_OFFSET + 0x1000_0000, 0x1000_0000, PTE_WRITABLE | PTE_DEVICE | PTE_NO_EXECUTE)
            .unwrap();
        let (pa2m, pte2m) = pt.lookup_leaf(HHDM_OFFSET + 0x1005_4321).unwrap();
        assert_eq!(pa2m, 0x1005_4321);
        assert_eq!(pte2m & (0b11 << 61), PTE_PBMT_IO);

        pt.map_1g(HHDM_OFFSET + 0x4000_0000, 0x8000_0000, PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE)
            .unwrap();
        let (pa1g, pte1g) = pt.lookup_leaf(HHDM_OFFSET + 0x4012_3456).unwrap();
        assert_eq!(pa1g, 0x8012_3456);
        assert_eq!(pte1g & (0b11 << 61), PTE_PBMT_NC);
    }
}

/// Switches to the newly built Sv48 higher-half page tables (`satp` mode = 9), enables FPU + SUM,
/// switches to the higher-half stack, passes `boot_info_virt` in `a0`, and jumps to `entry_virt`.
///
/// # Safety
/// Must be called only after `ExitBootServices`, with `root_phys` identity-mapping this function
/// and HHDM/kernel mappings valid for `stack_top_virt`, `boot_info_virt`, and `entry_virt`.
#[cfg(target_arch = "riscv64")]
pub unsafe fn jump_to_kernel(
    root_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
) -> ! {
    let satp = SATP_MODE_SV48 | ((root_phys >> 12) & SATP_PPN_MASK);
    unsafe {
        asm!(
            // Disable S-mode interrupts (SIE=bit 1), enable FPU (FS=1<<13) & SUM (1<<18)
            "csrc sstatus, {sie}",
            "csrs sstatus, {sstatus_en}",
            "csrw sie, zero",
            "csrw sscratch, zero",
            // Activate Sv48 paging and flush TLB
            "csrw satp, {satp}",
            "sfence.vma zero, zero",
            // Switch to higher-half 16-byte-aligned stack and call kernel _start(a0 = boot_info_virt)
            "mv sp, {stack}",
            "mv a0, {boot_info}",
            "jr {entry}",
            sie = in(reg) (1u64 << 1),
            sstatus_en = in(reg) ((1u64 << 13) | (1u64 << 18)),
            satp = in(reg) satp,
            stack = in(reg) (stack_top_virt & !15),
            boot_info = in(reg) boot_info_virt,
            entry = in(reg) entry_virt,
            options(noreturn)
        );
    }
}
