use super::hds::*;
use super::hw::EthUniversalZcHw;
use crate::rings::{
    IntelIceTxDesc16B, Mlx5RxSlot32B, 
    
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_hal::{HalError};

impl ZeroCopyDmaHw for EthUniversalZcHw {
    type RxDesc = EthZcRxDesc;
    type TxDesc = EthZcTxDesc;

    const RING_LEN: usize = ETH_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        self.tx_ring_iova = tx_ring_iova;
        self.rx_ring_iova = rx_ring_iova;
        if let Some(regs) = self.regs {
            let r = &self.desc.reg_map;
            let q_stride = (self.queue_id as u64) * 0x100;
            regs.write64_lo_hi(r.tx_ring_lo_reg + q_stride, tx_ring_iova);
            regs.write64_lo_hi(r.rx_ring_lo_reg + q_stride, rx_ring_iova);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        let mut silicon_raw = [0u8; 32];
        // Populate default Mlx5RxSlot32B / IntelIceRxDesc16B layout pointing to `buf_iova`.
        let slot = Mlx5RxSlot32B {
            byte_count: (ZC_PAGE_SIZE as u32).to_be(),
            lkey: 0x0000_0100u32.to_be(),
            addr_hi: ((buf_iova >> 32) as u32).to_be(),
            addr_lo: (buf_iova as u32).to_be(),
            cqe_byte_cnt: 0,
            cqe_wqe_counter: 0,
            cqe_sig: 0,
            cqe_op_own: 0xF0,
            rsvd: [0; 2],
        };
        unsafe {
            core::ptr::write_unaligned(silicon_raw.as_mut_ptr() as *mut Mlx5RxSlot32B, slot);
        }
        EthZcRxDesc {
            silicon_raw,
            hds_hdr_iova: 0,
            total_len: 0,
            hdr_len: 0,
            payload_offset: 0,
            hds_hardware_split: false,
            csum_good: false,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        let payload_len = desc.total_len.saturating_sub(desc.payload_offset);
        Some(ZcRxMeta {
            len: payload_len,
            offset: desc.payload_offset,
            csum_good: desc.csum_good,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        let mut silicon_raw = [0u8; 64];
        let ice = IntelIceTxDesc16B {
            buf_addr: buf_iova,
            cmd_type_offset_bsz: (1u64 << 4) | (1u64 << 6) | (((len as u64) & 0x3FFF) << 34),
        };
        unsafe {
            core::ptr::write_unaligned(
                silicon_raw.as_mut_ptr() as *mut IntelIceTxDesc16B,
                ice,
            );
        }
        EthZcTxDesc {
            silicon_raw,
            hdr_iova: 0,
            hdr_len: 0,
            payload_len: len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.rx_tail = tail;
        if let Some(regs) = self.regs {
            let db = self.desc.reg_map.rx_doorbell_reg + (self.queue_id as u64) * 0x10;
            regs.write32(db, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        self.tx_tail = tail;
        if let Some(regs) = self.regs {
            let db = self.desc.reg_map.tx_doorbell_reg + (self.queue_id as u64) * 0x10;
            regs.write32(db, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(regs) = self.regs {
            let mask_reg = self.desc.reg_map.irq_mask_reg + (self.queue_id as u64) * 4;
            regs.write32(mask_reg, 1u32 << (self.msix_vector & 31));
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(regs) = self.regs {
            let mask_reg = self.desc.reg_map.irq_mask_reg + (self.queue_id as u64) * 4;
            regs.write32(mask_reg, self.desc.reg_map.irq_disable_val);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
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

