//! RISC-V Sv48 4-level page table implementation (`satp` mode = 9) with superpage support
//! (2 MiB L1 megapages, 1 GiB L2 gigapages, 512 GiB L3 leaf detection) and Svpbmt memory attributes.

mod reclaim;

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use kernel_hal::{
    FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
#[cfg(target_arch = "riscv64")]
const SATP_MODE_SV48: u64 = 9 << 60;
pub(super) const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;

pub(super) const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;
const PTE_G: u64 = 1 << 5;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;
const PTE_LEAF_MASK: u64 = PTE_R | PTE_W | PTE_X;

/// Svpbmt Page-Based Memory Types (bits 62:61 of Sv39/Sv48/Sv57 leaf PTEs).
pub const PTE_PBMT_PMA: u64 = 0b00 << 61;
pub const PTE_PBMT_NC: u64 = 0b01 << 61;
pub const PTE_PBMT_IO: u64 = 0b10 << 61;

const MASK_4K: u64 = 0xfff;
pub(super) const MASK_2M: u64 = 0x1f_ffff;
pub(super) const MASK_1G: u64 = 0x3fff_ffff;
const MASK_512G: u64 = 0x7f_ffff_ffff;

pub struct Riscv64PageTable {
    pub(super) root_phys: PhysAddr,
    pub(super) hhdm_offset: u64,
}

impl Riscv64PageTable {
    pub const fn from_root_with_hhdm(root_phys: PhysAddr, hhdm_offset: u64) -> Self {
        Self {
            root_phys,
            hhdm_offset,
        }
    }

    pub fn from_active() -> Self {
        #[cfg(target_arch = "riscv64")]
        {
            let satp: u64;
            unsafe { asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack)) };
            Self {
                root_phys: PhysAddr::new((satp & SATP_PPN_MASK) << 12),
                hhdm_offset: HHDM_OFFSET,
            }
        }
        #[cfg(not(target_arch = "riscv64"))]
        {
            Self {
                root_phys: PhysAddr::new(0),
                hhdm_offset: HHDM_OFFSET,
            }
        }
    }

    pub const fn root_phys(&self) -> PhysAddr {
        self.root_phys
    }

    pub fn clear_lower_half(&mut self) {
        let root = self.table_mut(self.root_phys);
        for entry in root.iter_mut().take(256) {
            *entry = 0;
        }
        Self::flush_all_local();
    }

    #[inline]
    pub(super) fn table_mut(&self, phys: PhysAddr) -> &mut [u64; 512] {
        unsafe { &mut *((self.hhdm_offset + phys.as_u64()) as *mut [u64; 512]) }
    }

    #[inline]
    pub(super) fn table_ref(&self, phys: PhysAddr) -> &[u64; 512] {
        unsafe { &*((self.hhdm_offset + phys.as_u64()) as *const [u64; 512]) }
    }

    #[inline]
    pub(super) fn pte_to_phys(pte: u64) -> PhysAddr {
        PhysAddr::new(((pte >> 10) & SATP_PPN_MASK) << 12)
    }

    #[inline]
    pub(super) fn is_leaf(pte: u64) -> bool {
        (pte & PTE_LEAF_MASK) != 0
    }

    #[inline]
    pub fn encode_leaf(pa: PhysAddr, flags: PageFlags) -> u64 {
        let mut pte = (((pa.as_u64() >> 12) & SATP_PPN_MASK) << 10) | PTE_V | PTE_A | PTE_D;
        if flags.readable {
            pte |= PTE_R;
        }
        if flags.writable {
            pte |= PTE_W;
        }
        if flags.executable {
            pte |= PTE_X;
        }
        if flags.user {
            pte |= PTE_U;
        }
        if flags.global {
            pte |= PTE_G;
        }
        // Svpbmt memory type encoding (bits 62:61)
        pte |= match flags.mem_type {
            MemoryType::NormalWriteBack | MemoryType::EncryptedNormal => PTE_PBMT_PMA,
            MemoryType::WriteCombining => PTE_PBMT_NC,
            MemoryType::DeviceMmio => PTE_PBMT_IO,
        };
        pte
    }

    fn get_or_alloc(
        &self,
        table_phys: PhysAddr,
        idx: usize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<PhysAddr, HalError> {
        let entries = self.table_mut(table_phys);
        let e = entries[idx];
        if (e & PTE_V) != 0 {
            if Self::is_leaf(e) {
                return Err(HalError::AlreadyMapped);
            }
            Ok(Self::pte_to_phys(e))
        } else {
            let next = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    (self.hhdm_offset + next.as_u64()) as *mut u8,
                    0,
                    4096,
                );
            }
            entries[idx] = (((next.as_u64() >> 12) & SATP_PPN_MASK) << 10) | PTE_V;
            Ok(next)
        }
    }
}

impl PageTable for Riscv64PageTable {
    const LEVELS: usize = 4;

    fn root_phys(&self) -> PhysAddr {
        self.root_phys
    }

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
        let l3 = ((v >> 39) & 0x1ff) as usize;
        let l2 = ((v >> 30) & 0x1ff) as usize;
        let l1 = ((v >> 21) & 0x1ff) as usize;
        let l0 = ((v >> 12) & 0x1ff) as usize;

        match size {
            PageSize::Huge => {
                // 1 GiB gigapage at L2
                if (v & MASK_1G) != 0 || (p & MASK_1G) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let t2 = self.get_or_alloc(self.root_phys, l3, alloc)?;
                let entries = self.table_mut(t2);
                if (entries[l2] & PTE_V) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[l2] = Self::encode_leaf(PhysAddr::new(p & !MASK_1G), flags);
            }
            PageSize::Large => {
                // 2 MiB megapage at L1
                if (v & MASK_2M) != 0 || (p & MASK_2M) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let t2 = self.get_or_alloc(self.root_phys, l3, alloc)?;
                let t1 = self.get_or_alloc(t2, l2, alloc)?;
                let entries = self.table_mut(t1);
                if (entries[l1] & PTE_V) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[l1] = Self::encode_leaf(PhysAddr::new(p & !MASK_2M), flags);
            }
            PageSize::Base => {
                // 4 KiB base page at L0
                if (v & MASK_4K) != 0 || (p & MASK_4K) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let t2 = self.get_or_alloc(self.root_phys, l3, alloc)?;
                let t1 = self.get_or_alloc(t2, l2, alloc)?;
                let t0 = self.get_or_alloc(t1, l1, alloc)?;
                let entries = self.table_mut(t0);
                if (entries[l0] & PTE_V) != 0 {
                    return Err(HalError::AlreadyMapped);
                }
                entries[l0] = Self::encode_leaf(pa, flags);
            }
        }
        Self::flush_page_local(va);
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let v = va.as_u64();
        let l3 = ((v >> 39) & 0x1ff) as usize;
        let l2 = ((v >> 30) & 0x1ff) as usize;
        let l1 = ((v >> 21) & 0x1ff) as usize;
        let l0 = ((v >> 12) & 0x1ff) as usize;

        let e3 = self.table_ref(self.root_phys)[l3];
        if (e3 & PTE_V) == 0 {
            return Err(HalError::NotMapped);
        }
        if Self::is_leaf(e3) {
            self.table_mut(self.root_phys)[l3] = 0;
            Self::flush_page_local(va);
            return Ok(PhysAddr::new(Self::pte_to_phys(e3).as_u64() & !MASK_512G));
        }

        let t2_phys = Self::pte_to_phys(e3);
        let e2 = self.table_ref(t2_phys)[l2];
        if (e2 & PTE_V) == 0 {
            return Err(HalError::NotMapped);
        }
        if Self::is_leaf(e2) {
            self.table_mut(t2_phys)[l2] = 0;
            Self::flush_page_local(va);
            return Ok(PhysAddr::new(Self::pte_to_phys(e2).as_u64() & !MASK_1G));
        }

        let t1_phys = Self::pte_to_phys(e2);
        let e1 = self.table_ref(t1_phys)[l1];
        if (e1 & PTE_V) == 0 {
            return Err(HalError::NotMapped);
        }
        if Self::is_leaf(e1) {
            self.table_mut(t1_phys)[l1] = 0;
            Self::flush_page_local(va);
            return Ok(PhysAddr::new(Self::pte_to_phys(e1).as_u64() & !MASK_2M));
        }

        let t0_phys = Self::pte_to_phys(e1);
        let e0 = self.table_ref(t0_phys)[l0];
        if (e0 & PTE_V) == 0 {
            return Err(HalError::NotMapped);
        }
        self.table_mut(t0_phys)[l0] = 0;
        Self::flush_page_local(va);
        Ok(Self::pte_to_phys(e0))
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let v = va.as_u64();
        let l3 = ((v >> 39) & 0x1ff) as usize;
        let l2 = ((v >> 30) & 0x1ff) as usize;
        let l1 = ((v >> 21) & 0x1ff) as usize;
        let l0 = ((v >> 12) & 0x1ff) as usize;

        let e3 = self.table_ref(self.root_phys)[l3];
        if (e3 & PTE_V) == 0 {
            return None;
        }
        if Self::is_leaf(e3) {
            return Some(PhysAddr::new(
                (Self::pte_to_phys(e3).as_u64() & !MASK_512G) | (v & MASK_512G),
            ));
        }

        let e2 = self.table_ref(Self::pte_to_phys(e3))[l2];
        if (e2 & PTE_V) == 0 {
            return None;
        }
        if Self::is_leaf(e2) {
            return Some(PhysAddr::new(
                (Self::pte_to_phys(e2).as_u64() & !MASK_1G) | (v & MASK_1G),
            ));
        }

        let e1 = self.table_ref(Self::pte_to_phys(e2))[l1];
        if (e1 & PTE_V) == 0 {
            return None;
        }
        if Self::is_leaf(e1) {
            return Some(PhysAddr::new(
                (Self::pte_to_phys(e1).as_u64() & !MASK_2M) | (v & MASK_2M),
            ));
        }

        let e0 = self.table_ref(Self::pte_to_phys(e1))[l0];
        if (e0 & PTE_V) == 0 || !Self::is_leaf(e0) {
            return None;
        }
        Some(PhysAddr::new(
            Self::pte_to_phys(e0).as_u64() | (v & MASK_4K),
        ))
    }

    fn clone_kernel_half(&self, alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        let new_root = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let dst = self.table_mut(new_root);
        let src = self.table_ref(self.root_phys);
        for i in 0..256 {
            dst[i] = 0;
        }
        for i in 256..512 {
            dst[i] = src[i];
        }
        Ok(Self {
            root_phys: new_root,
            hhdm_offset: self.hhdm_offset,
        })
    }

    fn activate(&self) {
        #[cfg(target_arch = "riscv64")]
        {
            let satp = SATP_MODE_SV48 | (self.root_phys.as_u64() >> 12);
            unsafe {
                asm!("csrw satp, {}; sfence.vma zero, zero", in(reg) satp, options(nostack));
            }
        }
    }

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        self.reclaim_lower_half_impl(alloc)
    }

    fn flush_page_local(va: VirtAddr) {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("sfence.vma {}, zero", in(reg) va.as_u64(), options(nostack));
        }
        #[cfg(not(target_arch = "riscv64"))]
        {
            let _ = va;
        }
    }

    fn flush_all_local() {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("sfence.vma zero, zero", options(nostack));
        }
    }
}
