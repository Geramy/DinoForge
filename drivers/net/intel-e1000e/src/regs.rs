//! Intel 82574L / e1000e MMIO register offsets, control bits, and legacy TX/RX descriptors.

pub const REG_CTRL: u64 = 0x0000;
pub const REG_STATUS: u64 = 0x0008;
pub const REG_EERD: u64 = 0x0014;
pub const REG_IMC: u64 = 0x00D8;
pub const REG_RCTL: u64 = 0x0100;
pub const REG_TCTL: u64 = 0x0400;
pub const REG_RDBAL: u64 = 0x2800;
pub const REG_RDLEN: u64 = 0x2808;
pub const REG_RDH: u64 = 0x2810;
pub const REG_RDT: u64 = 0x2818;
pub const REG_TDBAL: u64 = 0x3800;
pub const REG_TDLEN: u64 = 0x3808;
pub const REG_TDH: u64 = 0x3810;
pub const REG_TDT: u64 = 0x3818;
pub const REG_RAL0: u64 = 0x5400;
pub const REG_RAH0: u64 = 0x5404;

pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_RST: u32 = 1 << 26;
pub const CTRL_PHY_RST: u32 = 1 << 31;
pub const EERD_START: u32 = 1 << 0;
/// 82574L/e1000e uses bit 1 (0x02) for DONE; 8254x legacy uses bit 4 (0x10).
pub const EERD_DONE_MASK: u32 = (1 << 1) | (1 << 4);
pub const RAH_AV: u32 = 1 << 31;

/// Legacy TX descriptor command bits: EOP (0x01) | IFCS (0x02) | IC (0x04) | RS (0x08).
pub const TX_CMD_EOP: u8 = 1 << 0;
pub const TX_CMD_IFCS: u8 = 1 << 1;
pub const TX_CMD_IC: u8 = 1 << 2;
pub const TX_CMD_RS: u8 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct E1000TxDesc {
    pub addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct E1000RxDesc {
    pub addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}
