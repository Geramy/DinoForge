//! AMD-Vi register definitions, DTE/PTE encoders, and command ring entries.

use crate::tables::PAGE_MASK_4K;
use kernel_hal::PhysAddr;

/// AMD-Vi DTE bit 0: Device Table Entry Valid.
pub const DTE_V: u64 = 1 << 0;
/// AMD-Vi DTE bit 1: Translation Information Valid.
pub const DTE_TV: u64 = 1 << 1;
/// AMD-Vi DTE bits 11:9: 4-level host I/O page table paging mode.
pub const DTE_MODE_4LEVEL: u64 = 4 << 9;
/// AMD-Vi DTE bit 61: I/O Read Permission.
pub const DTE_IR: u64 = 1 << 61;
/// AMD-Vi DTE bit 62: I/O Write Permission.
pub const DTE_IW: u64 = 1 << 62;

/// AMD-Vi I/O Page Table Entry Present bit.
pub const AMD_PTE_PR: u64 = 1 << 0;
/// AMD-Vi I/O Page Table Entry Force Coherent bit.
pub const AMD_PTE_FC: u64 = 1 << 60;
/// AMD-Vi I/O Page Table Entry Read Permission bit.
pub const AMD_PTE_IR: u64 = 1 << 61;
/// AMD-Vi I/O Page Table Entry Write Permission bit.
pub const AMD_PTE_IW: u64 = 1 << 62;
/// AMD-Vi physical address mask (bits 51:12).
pub const AMD_PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// AMD-Vi command opcode: `COMPLETION_WAIT` (0x01).
pub const CMD_COMPLETION_WAIT: u8 = 0x01;
/// AMD-Vi command opcode: `INVALIDATE_DEVTAB_ENTRY` (0x02).
pub const CMD_INVALIDATE_DEVTAB_ENTRY: u8 = 0x02;
/// AMD-Vi command opcode: `INVALIDATE_IOMMU_PAGES` (0x03).
pub const CMD_INVALIDATE_IOMMU_PAGES: u8 = 0x03;

// AMD-Vi MMIO Register Offsets
pub const AMD_MMIO_DEV_TAB_BASE: u64 = 0x0000;
pub const AMD_MMIO_CMD_BUF_BASE: u64 = 0x0008;
pub const AMD_MMIO_EVT_LOG_BASE: u64 = 0x0010;
pub const AMD_MMIO_CTRL: u64 = 0x0018;
pub const AMD_MMIO_CMD_HEAD: u64 = 0x2000;
pub const AMD_MMIO_CMD_TAIL: u64 = 0x2008;
pub const AMD_MMIO_EVT_HEAD: u64 = 0x2010;
pub const AMD_MMIO_EVT_TAIL: u64 = 0x2018;

// AMD-Vi Control Register bits
pub const AMD_CTRL_IOMMU_EN: u64 = 1 << 0;
pub const AMD_CTRL_EVT_LOG_EN: u64 = 1 << 2;
pub const AMD_CTRL_COHERENT: u64 = 1 << 5;
pub const AMD_CTRL_CMD_BUF_EN: u64 = 1 << 12;

/// Encodes a 64-bit AMD-Vi 4 KiB leaf I/O Page Table Entry (NextLevel = 0).
#[inline]
pub const fn encode_amd_pte(pa: PhysAddr, writable: bool) -> u64 {
    let rw = if writable {
        AMD_PTE_IR | AMD_PTE_IW
    } else {
        AMD_PTE_IR
    };
    AMD_PTE_PR | AMD_PTE_FC | rw | (pa.as_u64() & AMD_PTE_ADDR_MASK)
}

/// Encodes an intermediate AMD-Vi I/O Page Table directory entry pointing to `child_phys`
/// at `next_level` (`1..=3`).
#[inline]
pub const fn encode_amd_pde(child_phys: u64, next_level: u8) -> u64 {
    AMD_PTE_PR
        | (((next_level as u64) & 0x7) << 9)
        | AMD_PTE_IR
        | AMD_PTE_IW
        | (child_phys & AMD_PTE_ADDR_MASK)
}

/// 256-bit (32-byte) AMD-Vi Device Table Entry (`DTE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmdDte {
    pub words: [u64; 4],
}

impl AmdDte {
    /// Builds a valid 256-bit AMD-Vi Device Table Entry targeting `pt_root` for `domain_id`.
    pub const fn new(domain_id: u16, pt_root: PhysAddr, readable: bool, writable: bool) -> Self {
        let mut w0 = DTE_V | DTE_TV | DTE_MODE_4LEVEL | (pt_root.as_u64() & AMD_PTE_ADDR_MASK);
        if readable {
            w0 |= DTE_IR;
        }
        if writable {
            w0 |= DTE_IW;
        }
        let w1 = domain_id as u64;
        Self {
            words: [w0, w1, 0, 0],
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.words[0] & (DTE_V | DTE_TV)) == (DTE_V | DTE_TV)
    }

    #[inline]
    pub const fn domain_id(&self) -> u16 {
        (self.words[1] & 0xFFFF) as u16
    }

    #[inline]
    pub const fn pt_root(&self) -> PhysAddr {
        PhysAddr::new(self.words[0] & AMD_PTE_ADDR_MASK)
    }

    #[inline]
    pub const fn is_readable(&self) -> bool {
        (self.words[0] & DTE_IR) != 0
    }

    #[inline]
    pub const fn is_writable(&self) -> bool {
        (self.words[0] & DTE_IW) != 0
    }
}

/// 16-byte AMD-Vi Command Buffer Entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmdCmdEntry {
    pub words: [u64; 2],
}

impl AmdCmdEntry {
    /// Encodes `CMD_COMPLETION_WAIT` (`0x01`).
    pub const fn completion_wait(store_addr: u64, store_data: u64) -> Self {
        let s_flag = if store_addr != 0 { 1u64 } else { 0u64 };
        let w0 = ((CMD_COMPLETION_WAIT as u64) << 60)
            | (store_addr & 0x000F_FFFF_FFFF_FFF8)
            | s_flag;
        Self {
            words: [w0, store_data],
        }
    }

    /// Encodes `CMD_INVALIDATE_DEVTAB_ENTRY` (`0x02`).
    pub const fn invalidate_devtab_entry(device_id: u16) -> Self {
        let w0 = ((CMD_INVALIDATE_DEVTAB_ENTRY as u64) << 60) | (device_id as u64);
        Self { words: [w0, 0] }
    }

    /// Encodes `CMD_INVALIDATE_IOMMU_PAGES` (`0x03`).
    pub const fn invalidate_iommu_pages(domain_id: u16, addr: u64, invalidate_all: bool) -> Self {
        let w0 = ((CMD_INVALIDATE_IOMMU_PAGES as u64) << 60) | ((domain_id as u64) << 32);
        let w1 = if invalidate_all {
            0x7FFF_FFFF_FFFF_F001
        } else {
            addr & !PAGE_MASK_4K
        };
        Self { words: [w0, w1] }
    }

    #[inline]
    pub const fn opcode(&self) -> u8 {
        ((self.words[0] >> 60) & 0xF) as u8
    }
}

