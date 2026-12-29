use super::*;
use kernel_driver_kit::eth_ring_crtp::{
    EthernetRingHw, IrqStatus, LinkState, RxMeta, TxOffloadReq,
};
use kernel_net::nic::NicOffloads;
use crate::regs::{
    E1000RxDesc, E1000TxDesc, 
    REG_IMC, REG_RCTL, REG_RDBAL, REG_RDH,
    REG_RDLEN, REG_RDT, REG_STATUS, REG_TCTL, REG_TDBAL, REG_TDH, REG_TDLEN, REG_TDT, TX_CMD_EOP,
    TX_CMD_IC, TX_CMD_IFCS, TX_CMD_RS,
};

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
        let Some(regs) = self.regs else {
            return LinkState {
                up: true,
                speed_mbps: 1000,
                full_duplex: true,
            };
        };
        let st = regs.read32(REG_STATUS);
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
        let Some(regs) = self.regs else {
            return;
        };
        let tx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000TxDesc>() as u32);
        let rx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000RxDesc>() as u32);

        // TX ring (TDBAL/H, TDLEN, TDH, TDT, TCTL)
        regs.write64_lo_hi(REG_TDBAL, tx_ring_phys);
        regs.write32(REG_TDLEN, tx_bytes);
        regs.write32(REG_TDH, 0);
        regs.write32(REG_TDT, 0);
        regs.write32(REG_TCTL, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12)); // TCTL EN|PSP

        // RX ring (RDBAL/H, RDLEN, RDH, RDT, RCTL — BSIZE=2048B)
        regs.write64_lo_hi(REG_RDBAL, rx_ring_phys);
        regs.write32(REG_RDLEN, rx_bytes);
        regs.write32(REG_RDH, 0);
        regs.write32(REG_RDT, 0);
        regs.write32(REG_RCTL, (1 << 1) | (1 << 15) | (1 << 26)); // RCTL EN|BAM|SECRC
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(REG_TDT, tail as u32);
        }
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(REG_RDT, tail as u32);
        }
    }

    fn hw_enable_interrupts(&mut self) {
        match self.regs {
            Some(regs) => {
                regs.write32(REG_IMC, 0);
                regs.write32(REG_IMS, IMS_ENABLE_MASK);
            }
            None => {
                self.detached_imc = 0;
                self.detached_ims = IMS_ENABLE_MASK;
            }
        }
    }

    fn hw_disable_interrupts(&mut self) {
        match self.regs {
            Some(regs) => {
                regs.write32(REG_IMC, 0xFFFF_FFFF);
                regs.write32(REG_IMS, 0);
            }
            None => {
                self.detached_imc = 0xFFFF_FFFF;
                self.detached_ims = 0;
            }
        }
    }

    fn hw_ack_irq(&mut self) -> IrqStatus {
        let cause = match self.regs {
            Some(regs) => {
                let c = regs.read32(REG_ICR);
                if c != 0 {
                    // Acknowledge latched bits via W1C on real silicon.
                    regs.write32(REG_ICR, c);
                }
                c
            }
            None => {
                let c = self.detached_icr & self.detached_ims;
                self.detached_icr = 0;
                c
            }
        };
        IrqStatus {
            rx_ready: (cause & (ICR_RXT0 | ICR_RXDMT0 | ICR_RXO)) != 0,
            tx_done: (cause & (ICR_TXDW | ICR_TXQE)) != 0,
            link_change: (cause & ICR_LSC) != 0,
            rx_overrun: (cause & ICR_RXO) != 0,
            raw_cause: cause,
        }
    }
}
