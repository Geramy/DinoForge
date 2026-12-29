use super::hds::*;
use crate::device::{ICR_LSC, ICR_RXO, ICR_RXT0, ICR_TXDW, IMS_ENABLE_MASK, REG_ICR, REG_IMS};
use crate::regs::{
    E1000RxDesc, E1000TxDesc, REG_IMC, REG_RCTL, REG_RDBAL, REG_RDH, REG_RDLEN, REG_RDT, REG_TCTL,
    REG_TDBAL, REG_TDH, REG_TDLEN, REG_TDT, TX_CMD_EOP, TX_CMD_IC, TX_CMD_IFCS, TX_CMD_RS,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError};

/// Intel e1000e hardware leaf implementing `ZeroCopyDmaHw`.
pub struct E1000eZeroCopyHw {
    mode: ZcTransportMode,
    regs: Option<MmioRegion>,
    mac: [u8; 6],
    detached_ims: u32,
    detached_imc: u32,
    detached_icr: u32,
    bind_count: usize,
    detach_count: usize,
}

impl DriverMeta for E1000eZeroCopyHw {
    const NAME: &'static str = "intel-e1000e-zc";
    const KIND: DriverKind = DriverKind::Network;
}

impl E1000eZeroCopyHw {
    pub const fn new_detached(mac: [u8; 6]) -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            regs: None,
            mac,
            detached_ims: 0,
            detached_imc: 0xFFFF_FFFF,
            detached_icr: 0,
            bind_count: 0,
            detach_count: 0,
        }
    }

    #[inline]
    pub const fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn inject_detached_irq(&mut self, cause: u32) {
        self.detached_icr |= cause;
    }

    pub fn ims(&self) -> u32 {
        match self.regs {
            Some(regs) => regs.read32(REG_IMS),
            None => self.detached_ims,
        }
    }
}

impl ZeroCopyDmaHw for E1000eZeroCopyHw {
    type RxDesc = E1000eZcRxDesc;
    type TxDesc = E1000eZcTxDesc;

    const RING_LEN: usize = E1000E_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError> {
        let Some(regs) = self.regs else {
            return Ok(());
        };
        let tx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000eZcTxDesc>() as u32);
        let rx_bytes = (ring_len as u32) * (core::mem::size_of::<E1000eZcRxDesc>() as u32);
        regs.write64_lo_hi(REG_TDBAL, tx_ring_iova);
        regs.write32(REG_TDLEN, tx_bytes);
        regs.write32(REG_TDH, 0);
        regs.write32(REG_TDT, 0);
        regs.write32(REG_TCTL, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12));

        regs.write64_lo_hi(REG_RDBAL, rx_ring_iova);
        regs.write32(REG_RDLEN, rx_bytes);
        regs.write32(REG_RDH, 0);
        regs.write32(REG_RDT, 0);
        regs.write32(REG_RCTL, (1 << 1) | (1 << 15) | (1 << 26));
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        E1000eZcRxDesc {
            raw: E1000RxDesc {
                addr: buf_iova,
                length: 0,
                checksum: 0,
                status: 0,
                errors: 0,
                special: 0,
            },
            payload_offset: 0,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if (desc.raw.status & 1) == 0 {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.raw.length.saturating_sub(desc.payload_offset),
            offset: desc.payload_offset,
            csum_good: desc.raw.errors == 0,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, flags: ZcTxFlags) -> Self::TxDesc {
        let mut cmd = TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS;
        let (css, cso) = if flags.csum_l4 {
            cmd |= TX_CMD_IC;
            (34u8, 50u8)
        } else if flags.csum_ip {
            cmd |= TX_CMD_IC;
            (14u8, 24u8)
        } else {
            (0u8, 0u8)
        };
        E1000eZcTxDesc {
            raw: E1000TxDesc {
                addr: buf_iova,
                length: len,
                cso,
                cmd,
                status: 0,
                css,
                special: 0,
            },
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        (desc.raw.status & 1) != 0
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(REG_RDT, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(REG_TDT, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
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

    fn hw_disable_irqs(&mut self) {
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

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        let cause = match self.regs {
            Some(regs) => {
                let c = regs.read32(REG_ICR);
                if c != 0 {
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
        ZcIrqStatus {
            rx_ready: (cause & (ICR_RXT0 | ICR_RXO)) != 0,
            tx_done: (cause & ICR_TXDW) != 0,
            iommu_fault: (cause & ICR_LSC) != 0 && false,
            raw_cause: cause,
        }
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.regs = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.regs = None;
        self.detach_count += 1;
    }
}

