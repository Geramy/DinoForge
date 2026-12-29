//! ARM SMMUv3 register definitions, STE/CD/PTE encoders, and command queue entries.

use crate::tables::PAGE_MASK_4K;
use kernel_hal::PhysAddr;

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

