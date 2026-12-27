//! Intel 82574L / e1000e PCIe Gigabit Ethernet CRTP hardware leaf.

use kernel_driver_kit::eth_ring_crtp::{
    EthernetRingEngine, EthernetRingHw, LinkState, RxMeta, TxOffloadReq,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};
use kernel_net::nic::NicOffloads;

use crate::regs::{
    CTRL_PHY_RST, CTRL_RST, CTRL_SLU, E1000RxDesc, E1000TxDesc, EERD_DONE_MASK, EERD_START,
    RAH_AV, REG_CTRL, REG_EERD, REG_IMC, REG_RAH0, REG_RAL0, REG_RCTL, REG_RDBAL, REG_RDH,
    REG_RDLEN, REG_RDT, REG_STATUS, REG_TCTL, REG_TDBAL, REG_TDH, REG_TDLEN, REG_TDT, TX_CMD_EOP,
    TX_CMD_IC, TX_CMD_IFCS, TX_CMD_RS,
};

pub struct IntelE1000eHw {
    regs: MmioRegion,
    mac: [u8; 6],
}

pub type IntelE1000eDevice<D> = EthernetRingEngine<IntelE1000eHw, D>;

impl IntelE1000eHw {
    /// Reads a 16-bit word from the e1000e EEPROM/NVM via `EERD` (0x0014).
    /// Supports both 82574L/e1000e (`addr << 2`, DONE bit 1) and 8254x (`addr << 8`, DONE bit 4).
    pub fn read_eeprom_word(regs: MmioRegion, word_addr: u16, legacy_8254x: bool) -> Option<u16> {
        let shift = if legacy_8254x { 8 } else { 2 };
        regs.write32(REG_EERD, ((word_addr as u32) << shift) | EERD_START);
        for _ in 0..10_000u32 {
            let val = regs.read32(REG_EERD);
            if (val & EERD_DONE_MASK) != 0 {
                return Some((val >> 16) as u16);
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Performs hardware reset (`CTRL.RST`), clears interrupts, resolves MAC via RAL0/RAH0 with
    /// EEPROM/NVM fallback, and raises `CTRL.SLU`.
    pub fn init_from_mmio(regs: MmioRegion, device_id: u16, fallback_seed: u8) -> Self {
        // Silence interrupts before reset
        regs.write32(REG_IMC, 0xFFFF_FFFF);

        // Issue CTRL.RST (bit 26) and poll boundedly for self-clear
        let ctrl = regs.read32(REG_CTRL);
        regs.write32(REG_CTRL, ctrl | CTRL_RST);
        for _ in 0..100_000u32 {
            if (regs.read32(REG_CTRL) & CTRL_RST) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Mask interrupts again after reset and bring link up (CTRL.SLU, clear PHY_RST)
        regs.write32(REG_IMC, 0xFFFF_FFFF);
        let post_ctrl = (regs.read32(REG_CTRL) & !(CTRL_RST | CTRL_PHY_RST)) | CTRL_SLU;
        regs.write32(REG_CTRL, post_ctrl);

        // 1. Read MAC from RAL0 (0x5400) / RAH0 (0x5404)
        let ral = regs.read32(REG_RAL0);
        let rah = regs.read32(REG_RAH0);
        let mut mac = [
            (ral & 0xFF) as u8,
            ((ral >> 8) & 0xFF) as u8,
            ((ral >> 16) & 0xFF) as u8,
            ((ral >> 24) & 0xFF) as u8,
            (rah & 0xFF) as u8,
            ((rah >> 8) & 0xFF) as u8,
        ];

        // 2. EEPROM/NVM MAC fallback if RAL0/RAH0 are blank or invalid
        let is_invalid = |m: [u8; 6]| m == [0; 6] || m == [0xFF; 6] || (m[0] & 0x01) != 0;
        if is_invalid(mac) {
            let legacy_8254x = device_id == 0x100E;
            if let (Some(w0), Some(w1), Some(w2)) = (
                Self::read_eeprom_word(regs, 0, legacy_8254x),
                Self::read_eeprom_word(regs, 1, legacy_8254x),
                Self::read_eeprom_word(regs, 2, legacy_8254x),
            ) {
                let nvm_mac = [
                    (w0 & 0xFF) as u8,
                    (w0 >> 8) as u8,
                    (w1 & 0xFF) as u8,
                    (w1 >> 8) as u8,
                    (w2 & 0xFF) as u8,
                    (w2 >> 8) as u8,
                ];
                if !is_invalid(nvm_mac) {
                    mac = nvm_mac;
                }
            }
        }

        // 3. Deterministic locally-administered MAC fallback if both RAL/RAH & EEPROM are blank
        if is_invalid(mac) {
            mac = [
                0x02,
                0x80,
                0x86,
                (device_id >> 8) as u8,
                (device_id & 0xFF) as u8,
                fallback_seed,
            ];
        }

        // Program resolved MAC back into RAL0/RAH0 with Address Valid (AV) bit
        let ral_val = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let rah_val = (u16::from_le_bytes([mac[4], mac[5]]) as u32) | RAH_AV;
        regs.write32(REG_RAL0, ral_val);
        regs.write32(REG_RAH0, rah_val);

        Self { regs, mac }
    }
}

impl DriverMeta for IntelE1000eHw {
    const NAME: &'static str = "intel-e1000e";
    const KIND: DriverKind = DriverKind::Network;
}

impl PciDriverHw for IntelE1000eHw {
    const VENDOR_ID: u16 = 0x8086;
    const DEVICE_IDS: &'static [u16] = &[0x10D3, 0x100E, 0x153A];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?;
        if !bar0.is_mmio || bar0.base == 0 {
            return Err(HalError::NotMapped);
        }
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let va = ctx
            .mmio_bridge
            .map_aperture(bar0.base, 0x20000, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(va.as_u64());
        let seed = ctx.dev.bdf.bus ^ (ctx.dev.bdf.device << 3) ^ ctx.dev.bdf.function;
        Ok(Self::init_from_mmio(regs, ctx.dev.device_id, seed))
    }
}

impl EthernetRingHw for IntelE1000eHw {
    type TxDesc = E1000TxDesc;
    type RxDesc = E1000RxDesc;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX)
    }

    fn hw_link_state(&self) -> LinkState {
        let st = self.regs.read32(REG_STATUS);
        let up = (st & (1 << 1)) != 0;
        let speed_mbps = match (st >> 6) & 0x3 {
            0 => 10,
            1 => 100,
            _ => 1000,
        };
        LinkState {
            up,
            speed_mbps,
            full_duplex: (st & 1) != 0,
        }
    }

    fn encode_tx_desc(buf_phys: u64, len: u16, offloads: TxOffloadReq) -> Self::TxDesc {
        let mut cmd = TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS;
        let (css, cso) = if offloads.csum_l4 {
            cmd |= TX_CMD_IC;
            // Start checksum after 14B Eth + 20B IPv4; TCP checksum offset = 34 + 16 = 50
            (34u8, 50u8)
        } else if offloads.csum_ip {
            cmd |= TX_CMD_IC;
            // IPv4 header checksum starts at byte 14, checksum field at byte 24
            (14u8, 24u8)
        } else {
            (0u8, 0u8)
        };
        E1000TxDesc {
            addr: buf_phys,
            length: len,
            cso,
            cmd,
            status: 0,
            css,
            special: 0,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        (desc.status & 1) != 0
    }

    fn encode_rx_desc(buf_phys: u64) -> Self::RxDesc {
        E1000RxDesc {
            addr: buf_phys,
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<RxMeta> {
        if (desc.status & 1) != 0 {
            Some(RxMeta {
                len: desc.length,
                csum_good: desc.errors == 0,
            })
        } else {
            None
        }
    }

    fn hw_program_rings(&mut self, tx_ring_phys: u64, rx_ring_phys: u64, ring_len: u16) {
        let tx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000TxDesc>() as u32);
        let rx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000RxDesc>() as u32);

        // TX ring (TDBAL/H, TDLEN, TDH, TDT, TCTL)
        self.regs.write64_lo_hi(REG_TDBAL, tx_ring_phys);
        self.regs.write32(REG_TDLEN, tx_bytes);
        self.regs.write32(REG_TDH, 0);
        self.regs.write32(REG_TDT, 0);
        self.regs
            .write32(REG_TCTL, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12)); // TCTL EN|PSP

        // RX ring (RDBAL/H, RDLEN, RDH, RDT, RCTL — BSIZE=2048B)
        self.regs.write64_lo_hi(REG_RDBAL, rx_ring_phys);
        self.regs.write32(REG_RDLEN, rx_bytes);
        self.regs.write32(REG_RDH, 0);
        self.regs.write32(REG_RDT, 0);
        self.regs
            .write32(REG_RCTL, (1 << 1) | (1 << 15) | (1 << 26)); // RCTL EN|BAM|SECRC
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        self.regs.write32(REG_TDT, tail as u32);
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.regs.write32(REG_RDT, tail as u32);
    }
}
