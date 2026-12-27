use crate::tables::{
    CMD_RING_LEN, DomainRoot, FixedIovaTable, HW_CMD_RING_ENTRIES, MAX_HW_DOMAINS, PAGE_MASK_4K,
    PAGE_SIZE_4K, PT_POOL_CAPACITY, PtFramePool, alloc_zero_4k, find_domain_root,
    get_or_alloc_domain_root,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, Iommu, PhysAddr};

/// ARM SMMUv3 STE bit 0: Valid.
pub const STE_V: u64 = 1 << 0;
/// ARM SMMUv3 STE Config = `0b101` (Stage 1 translate, Stage 2 bypass).
pub const STE_CONFIG_S1_TRANS: u64 = 0b101 << 1;
/// ARM SMMUv3 CD bit 31: Valid.
pub const CD_V: u64 = 1 << 31;
/// ARM SMMUv3 CD bit 41: AArch64 translation table format.
pub const CD_AA64: u64 = 1 << 41;
/// ARM SMMUv3 CD T0SZ = 16 (48-bit input address space).
pub const CD_T0SZ_48BIT: u64 = 16;
/// ARM SMMUv3 CD EPD1 (disable TTBR1 walks).
pub const CD_EPD1: u64 = 1 << 30;

/// ARM SMMUv3 command opcode: `CMD_CFGI_STE` (0x03).
pub const CMD_CFGI_STE: u8 = 0x03;
/// ARM SMMUv3 command opcode: `CMD_TLBI_NH_VA` (0x12).
pub const CMD_TLBI_NH_VA: u8 = 0x12;
/// ARM SMMUv3 command opcode: `CMD_SYNC` (0x46).
pub const CMD_SYNC: u8 = 0x46;

/// ARMv8 Stage-1 4 KiB leaf PTE / table descriptor bits.
pub const SMMU_PTE_VALID_PAGE: u64 = 0b11;
pub const SMMU_PTE_TABLE_DESC: u64 = 0b11;
pub const SMMU_PTE_SH_INNER: u64 = 0b11 << 8;
pub const SMMU_PTE_AF: u64 = 1 << 10;
pub const SMMU_PTE_AP_RO: u64 = 0b10 << 6;
pub const SMMU_PTE_XN: u64 = (1 << 53) | (1 << 54);
pub const SMMU_PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

// ARM SMMUv3 MMIO Register Offsets
pub const SMMU_MMIO_CR0: u64 = 0x0020;
pub const SMMU_MMIO_CR0ACK: u64 = 0x0024;
pub const SMMU_MMIO_STRTAB_BASE: u64 = 0x0080;
pub const SMMU_MMIO_STRTAB_BASE_CFG: u64 = 0x0088;
pub const SMMU_MMIO_CMDQ_BASE: u64 = 0x0090;
pub const SMMU_MMIO_CMDQ_PROD: u64 = 0x0098;
pub const SMMU_MMIO_CMDQ_CONS: u64 = 0x009C;

pub const SMMU_CR0_SMMUEN: u32 = 1 << 0;
pub const SMMU_CR0_CMDQEN: u32 = 1 << 3;

/// Encodes a 64-bit ARM SMMUv3 Stage-1 4 KiB page descriptor.
#[inline]
pub const fn encode_smmu_pte(pa: PhysAddr, writable: bool) -> u64 {
    let ap = if writable { 0 } else { SMMU_PTE_AP_RO };
    SMMU_PTE_VALID_PAGE
        | SMMU_PTE_AF
        | SMMU_PTE_SH_INNER
        | ap
        | SMMU_PTE_XN
        | (pa.as_u64() & SMMU_PTE_ADDR_MASK)
}

/// Encodes a 64-bit ARMv8 Stage-1 intermediate table descriptor (L0/L1/L2).
#[inline]
pub const fn encode_smmu_table_desc(child_phys: u64) -> u64 {
    SMMU_PTE_TABLE_DESC | (child_phys & SMMU_PTE_ADDR_MASK)
}

/// 64-byte ARM SMMUv3 Stream Table Entry (`STE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SmmuSte {
    pub words: [u64; 8],
}

impl SmmuSte {
    /// Builds a Stage-1 translating 64-byte SMMUv3 STE pointing at `cd_base`.
    pub const fn new_stage1(cd_base: PhysAddr, vmid: u16) -> Self {
        let w0 = STE_V | STE_CONFIG_S1_TRANS | (cd_base.as_u64() & 0x000F_FFFF_FFFF_FFC0);
        // Inner-shareable, write-back read/write allocate CD fetch attributes
        let w1 = (1u64 << 2) | (1u64 << 4) | (3u64 << 6);
        let w2 = vmid as u64;
        Self {
            words: [w0, w1, w2, 0, 0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.words[0] & STE_V) != 0
    }

    #[inline]
    pub const fn cd_base(&self) -> PhysAddr {
        PhysAddr::new(self.words[0] & 0x000F_FFFF_FFFF_FFC0)
    }

    #[inline]
    pub const fn vmid(&self) -> u16 {
        (self.words[2] & 0xFFFF) as u16
    }
}

/// 64-byte ARM SMMUv3 Context Descriptor (`CD`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SmmuCd {
    pub words: [u64; 8],
}

impl SmmuCd {
    /// Builds a 64-byte AArch64 Stage-1 SMMUv3 Context Descriptor with 4 KiB granule.
    pub const fn new(asid: u16, ttbr0: PhysAddr) -> Self {
        let w0 = CD_T0SZ_48BIT
            | (1u64 << 8)   // IR0 = WB-RA-WA
            | (1u64 << 10)  // OR0 = WB-RA-WA
            | (3u64 << 12)  // SH0 = Inner Shareable
            | CD_EPD1
            | CD_V
            | CD_AA64
            | ((asid as u64) << 48);
        let w1 = ttbr0.as_u64() & 0x000F_FFFF_FFFF_FFF0;
        // Attr0 = Normal WB (0xFF), Attr1 = Device-nGnRnE (0x00)
        let w3 = 0x0000_0000_0000_00FF;
        Self {
            words: [w0, w1, 0, w3, 0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.words[0] & CD_V) != 0
    }

    #[inline]
    pub const fn asid(&self) -> u16 {
        ((self.words[0] >> 48) & 0xFFFF) as u16
    }

    #[inline]
    pub const fn ttbr0(&self) -> PhysAddr {
        PhysAddr::new(self.words[1] & 0x000F_FFFF_FFFF_FFF0)
    }
}

/// 16-byte ARM SMMUv3 Command Queue Entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SmmuCmd {
    pub words: [u64; 2],
}

impl SmmuCmd {
    /// Encodes `CMD_CFGI_STE` (`0x03`) for Stream ID `sid`.
    pub const fn cfgi_ste(sid: u32, leaf: bool) -> Self {
        let w0 = (CMD_CFGI_STE as u64) | ((sid as u64) << 32);
        let w1 = if leaf { 1u64 } else { 0u64 };
        Self { words: [w0, w1] }
    }

    /// Encodes `CMD_TLBI_NH_VA` (`0x12`) targeting `(vmid, asid, va)`.
    pub const fn tlbi_nh_va(vmid: u16, asid: u16, va: u64, leaf: bool) -> Self {
        let w0 = (CMD_TLBI_NH_VA as u64) | ((vmid as u64) << 32) | ((asid as u64) << 48);
        let w1 = (va & !PAGE_MASK_4K) | if leaf { 1u64 } else { 0u64 };
        Self { words: [w0, w1] }
    }

    /// Encodes `CMD_SYNC` (`0x46`) completion barrier.
    pub const fn sync() -> Self {
        Self {
            words: [CMD_SYNC as u64, 0],
        }
    }

    #[inline]
    pub const fn opcode(&self) -> u8 {
        (self.words[0] & 0xFF) as u8
    }
}

#[derive(Clone, Copy)]
struct SmmuHwState {
    hhdm_offset: u64,
    strtab_phys: u64,
    cd_tab_phys: u64,
    cmdq_phys: u64,
    hw_cmd_prod: usize,
    roots: [DomainRoot; MAX_HW_DOMAINS],
    pool: PtFramePool<PT_POOL_CAPACITY>,
}

/// ARM SMMUv3 CRTP hardware driver implementing `kernel_hal::Iommu`.
pub struct ArmSmmuV3 {
    mmio: Option<MmioRegion>,
    hw: Option<SmmuHwState>,
    table: FixedIovaTable,
    stes: [SmmuSte; 8],
    cds: [SmmuCd; 8],
    cmd_ring: [SmmuCmd; CMD_RING_LEN],
    cmd_prod: usize,
    flush_count: u64,
}

impl DriverMeta for ArmSmmuV3 {
    const NAME: &'static str = "arm-smmu-v3";
    const KIND: DriverKind = DriverKind::Bus;
}

impl ArmSmmuV3 {
    /// Creates a new ARM SMMUv3 controller.
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let mmio = match mmio_base {
            Some(base) => Some(MmioRegion::new(base)),
            None => None,
        };
        Self {
            mmio,
            hw: None,
            table: FixedIovaTable::new(),
            stes: [SmmuSte { words: [0; 8] }; 8],
            cds: [SmmuCd { words: [0; 8] }; 8],
            cmd_ring: [SmmuCmd { words: [0; 2] }; CMD_RING_LEN],
            cmd_prod: 0,
            flush_count: 0,
        }
    }

    /// Binds live ARM SMMUv3 MMIO registers + physical DMA backing memory for Stream Table,
    /// Context Descriptor table, Command Queue, and 4-level Stage-1 page tables.
    pub fn bind_hardware<FA: FrameAllocator>(
        &mut self,
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<(), HalError> {
        let strtab_phys = alloc_zero_4k(hhdm_offset, alloc)?;
        let cd_tab_phys = alloc_zero_4k(hhdm_offset, alloc)?;
        let cmdq_phys = alloc_zero_4k(hhdm_offset, alloc)?;

        let mut pool = PtFramePool::<PT_POOL_CAPACITY>::empty();
        for i in 0..PT_POOL_CAPACITY {
            if let Some(f) = alloc.alloc_frame() {
                pool.frames[i] = f.as_u64();
                pool.len += 1;
            } else {
                break;
            }
        }
        if pool.len < 4 {
            return Err(HalError::OutOfMemory);
        }

        let mmio = MmioRegion::new(mmio_virt);
        // Disable SMMU before configuring tables
        mmio.write32(SMMU_MMIO_CR0, 0);
        // Linear Stream Table of 64 entries (log2size = 6, 64 * 64B = 4 KiB)
        mmio.write64_lo_hi(
            SMMU_MMIO_STRTAB_BASE,
            (strtab_phys & 0x000F_FFFF_FFFF_FFC0) | (1u64 << 62),
        );
        mmio.write32(SMMU_MMIO_STRTAB_BASE_CFG, 6);
        // Command Queue of 256 entries (log2size = 8, 256 * 16B = 4 KiB)
        mmio.write64_lo_hi(SMMU_MMIO_CMDQ_BASE, (cmdq_phys & 0x000F_FFFF_FFFF_FFE0) | 8);
        mmio.write32(SMMU_MMIO_CMDQ_PROD, 0);
        mmio.write32(SMMU_MMIO_CMDQ_CONS, 0);
        fence(Ordering::Release);
        mmio.write32(SMMU_MMIO_CR0, SMMU_CR0_SMMUEN | SMMU_CR0_CMDQEN);

        self.mmio = Some(mmio);
        self.hw = Some(SmmuHwState {
            hhdm_offset,
            strtab_phys,
            cd_tab_phys,
            cmdq_phys,
            hw_cmd_prod: 0,
            roots: [DomainRoot::EMPTY; MAX_HW_DOMAINS],
            pool,
        });
        Ok(())
    }

    pub fn is_hw_bound(&self) -> bool {
        self.hw.is_some()
    }

    pub fn domain_pt_root(&self, domain_id: u32) -> Option<PhysAddr> {
        let hw = self.hw.as_ref()?;
        find_domain_root(&hw.roots, domain_id).map(PhysAddr::new)
    }

    /// Walks the real 4-level ARM SMMUv3 Stage-1 page tables in physical DMA memory and returns L3 PTE.
    pub fn walk_hw_pt(&self, domain_id: u32, iova: u64) -> Option<u64> {
        let hw = self.hw.as_ref()?;
        let mut table_phys = find_domain_root(&hw.roots, domain_id)?;
        let shifts = [39u32, 30, 21, 12];
        for (lvl_idx, &shift) in shifts.iter().enumerate() {
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry_ptr = (hw.hhdm_offset + table_phys + (idx * 8) as u64) as *const u64;
            let entry = unsafe { core::ptr::read_volatile(entry_ptr) };
            if (entry & 0b11) != 0b11 {
                return None;
            }
            if lvl_idx == 3 {
                return Some(entry);
            }
            table_phys = entry & SMMU_PTE_ADDR_MASK;
        }
        None
    }

    /// Installs a 64-byte Stream Table Entry and Context Descriptor pair (and writes into DMA
    /// STRTAB + CD table when hardware-bound).
    pub fn install_stream(
        &mut self,
        slot: usize,
        cd_base: PhysAddr,
        ttbr0: PhysAddr,
        vmid: u16,
        asid: u16,
    ) -> Result<(SmmuSte, SmmuCd), HalError> {
        if slot >= self.stes.len() {
            return Err(HalError::Exhausted);
        }
        let actual_cd_base = if let Some(hw) = &self.hw {
            PhysAddr::new(hw.cd_tab_phys + (slot as u64) * 64)
        } else {
            cd_base
        };
        let ste = SmmuSte::new_stage1(actual_cd_base, vmid);
        let cd = SmmuCd::new(asid, ttbr0);
        self.stes[slot] = ste;
        self.cds[slot] = cd;
        if let Some(hw) = &self.hw {
            let cd_dst = (hw.hhdm_offset + hw.cd_tab_phys + (slot as u64) * 64) as *mut SmmuCd;
            let ste_dst = (hw.hhdm_offset + hw.strtab_phys + (slot as u64) * 64) as *mut SmmuSte;
            unsafe {
                core::ptr::write_volatile(cd_dst, cd);
                fence(Ordering::Release);
                core::ptr::write_volatile(ste_dst, ste);
            }
            fence(Ordering::Release);
            self.push_cmd(SmmuCmd::cfgi_ste(slot as u32, true));
        }
        self.push_cmd(SmmuCmd::sync());
        Ok((ste, cd))
    }

    pub fn translate(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        self.table.translate(domain_id, iova)
    }

    pub fn lookup_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if let Some(hw_pte) = self.walk_hw_pt(domain_id, iova) {
            return Some(hw_pte);
        }
        self.table.lookup_pte(domain_id, iova)
    }

    pub fn active_mappings(&self) -> usize {
        self.table.count()
    }

    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }

    pub fn last_command(&self) -> Option<SmmuCmd> {
        if self.cmd_prod == 0 {
            return None;
        }
        Some(self.cmd_ring[(self.cmd_prod - 1) % CMD_RING_LEN])
    }

    pub fn recent_command(&self, back: usize) -> Option<SmmuCmd> {
        if back >= self.cmd_prod || back >= CMD_RING_LEN {
            return None;
        }
        Some(self.cmd_ring[(self.cmd_prod - 1 - back) % CMD_RING_LEN])
    }

    fn map_hw_pages(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let Some(hw) = &mut self.hw else {
            return Ok(());
        };
        let hhdm = hw.hhdm_offset;
        let root_phys = get_or_alloc_domain_root(
            &mut hw.roots,
            &mut hw.pool,
            hhdm,
            PAGE_SIZE_4K,
            domain_id,
        )?;
        let pages = len / PAGE_SIZE_4K;
        let shifts = [39u32, 30, 21, 12];
        for p in 0..pages {
            let off = (p * PAGE_SIZE_4K) as u64;
            let page_iova = iova + off;
            let page_pa = PhysAddr::new(pa.as_u64() + off);
            let mut table_phys = root_phys;
            for (lvl_idx, &shift) in shifts.iter().enumerate() {
                let idx = ((page_iova >> shift) & 0x1FF) as usize;
                let entry_ptr = (hhdm + table_phys + (idx * 8) as u64) as *mut u64;
                if lvl_idx == 3 {
                    let leaf = encode_smmu_pte(page_pa, writable);
                    unsafe { core::ptr::write_volatile(entry_ptr, leaf) };
                } else {
                    let cur = unsafe { core::ptr::read_volatile(entry_ptr) };
                    if (cur & 0b11) == 0b11 {
                        table_phys = cur & SMMU_PTE_ADDR_MASK;
                    } else {
                        let child = hw.pool.alloc_zeroed(hhdm, PAGE_SIZE_4K)?;
                        let desc = encode_smmu_table_desc(child);
                        unsafe { core::ptr::write_volatile(entry_ptr, desc) };
                        table_phys = child;
                    }
                }
            }
        }
        fence(Ordering::Release);
        Ok(())
    }

    fn unmap_hw_pages(&mut self, domain_id: u32, iova: u64, len: usize) {
        let Some(hw) = &self.hw else {
            return;
        };
        let Some(root_phys) = find_domain_root(&hw.roots, domain_id) else {
            return;
        };
        let hhdm = hw.hhdm_offset;
        let pages = len / PAGE_SIZE_4K;
        let shifts = [39u32, 30, 21, 12];
        for p in 0..pages {
            let page_iova = iova + (p * PAGE_SIZE_4K) as u64;
            let mut table_phys = root_phys;
            for (lvl_idx, &shift) in shifts.iter().enumerate() {
                let idx = ((page_iova >> shift) & 0x1FF) as usize;
                let entry_ptr = (hhdm + table_phys + (idx * 8) as u64) as *mut u64;
                if lvl_idx == 3 {
                    unsafe { core::ptr::write_volatile(entry_ptr, 0) };
                } else {
                    let cur = unsafe { core::ptr::read_volatile(entry_ptr) };
                    if (cur & 0b11) != 0b11 {
                        break;
                    }
                    table_phys = cur & SMMU_PTE_ADDR_MASK;
                }
            }
        }
        fence(Ordering::Release);
    }

    fn push_cmd(&mut self, cmd: SmmuCmd) {
        let idx = self.cmd_prod % CMD_RING_LEN;
        self.cmd_ring[idx] = cmd;
        self.cmd_prod = self.cmd_prod.wrapping_add(1);

        if let Some(hw) = &mut self.hw {
            let hw_idx = hw.hw_cmd_prod % HW_CMD_RING_ENTRIES;
            let dst = (hw.hhdm_offset + hw.cmdq_phys + (hw_idx * 16) as u64) as *mut SmmuCmd;
            unsafe { core::ptr::write_volatile(dst, cmd) };
            hw.hw_cmd_prod = hw.hw_cmd_prod.wrapping_add(1);
            let prod_reg = (hw.hw_cmd_prod & 0x1FF) as u32; // index + wrap bit for 256-entry ring
            fence(Ordering::Release);
            if let Some(mmio) = self.mmio {
                mmio.write32(SMMU_MMIO_CMDQ_PROD, prod_reg);
                // Poll CMDQ_CONS for command queue drain (bounded spin)
                let mut spins = 0u32;
                while (mmio.read32(SMMU_MMIO_CMDQ_CONS) & 0x1FF) != prod_reg && spins < 10_000 {
                    core::hint::spin_loop();
                    spins += 1;
                }
            }
        } else {
            fence(Ordering::Release);
            if let Some(mmio) = self.mmio {
                mmio.write32(SMMU_MMIO_CMDQ_PROD, (self.cmd_prod % CMD_RING_LEN) as u32);
            }
        }
    }
}

impl Iommu for ArmSmmuV3 {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let pte = encode_smmu_pte(pa, writable);
        self.table
            .insert(domain_id, iova, pa, len, writable, pte, PAGE_MASK_4K)?;
        if let Err(e) = self.map_hw_pages(domain_id, iova, pa, len, writable) {
            let _ = self.table.remove(domain_id, iova, len, PAGE_MASK_4K);
            return Err(e);
        }
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        self.table.remove(domain_id, iova, len, PAGE_MASK_4K)?;
        self.unmap_hw_pages(domain_id, iova, len);
        self.push_cmd(SmmuCmd::tlbi_nh_va(0, domain_id as u16, iova, true));
        self.push_cmd(SmmuCmd::sync());
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        self.push_cmd(SmmuCmd::tlbi_nh_va(0, domain_id as u16, 0, false));
        self.push_cmd(SmmuCmd::sync());
        self.flush_count = self.flush_count.wrapping_add(1);
    }
}
