//! Qualcomm WCN7851 / FastConnect 7900 (`ath12k`) Zero-Copy CRTP Silicon Leaf (`QcomWcn7851ZcLeaf`).

use crate::profiles::{WifiChipDescriptor, qcom_wcn7851_descriptor};
use crate::zc_wifi::{WIFI_ZC_RING_LEN, WifiHwCipher, WifiZcHw, WifiZcRxDesc, WifiZcTxDesc};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{ZcIrqStatus, ZcRxMeta, ZcTransportMode, ZcTxFlags, ZeroCopyDmaHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Qualcomm PCIe interrupt enable mask (`PCIE_INTR_ENABLE`).
pub const QCOM_PCIE_INTR_ENABLE_VAL: u32 = 0x0000_0007;

/// Per-chip Qualcomm WCN7851 Wi-Fi 7 zero-copy CRTP leaf.
pub struct QcomWcn7851ZcLeaf {
    desc: &'static WifiChipDescriptor,
    mode: ZcTransportMode,
    regs: Option<MmioRegion>,
    cipher: WifiHwCipher,
    msix_vector: u32,
    irq_enabled: bool,
    pending_irq: ZcIrqStatus,
    bind_count: usize,
    detach_count: usize,
}

impl DriverMeta for QcomWcn7851ZcLeaf {
    const NAME: &'static str = "qcom-wcn7851-zc";
    const KIND: DriverKind = DriverKind::Network;
}

impl QcomWcn7851ZcLeaf {
    pub fn new_detached(msix_vector: u32) -> Self {
        Self::from_descriptor(qcom_wcn7851_descriptor(), msix_vector)
    }

    pub const fn from_descriptor(desc: &'static WifiChipDescriptor, msix_vector: u32) -> Self {
        Self {
            desc,
            mode: ZcTransportMode::DetachedMock,
            regs: None,
            cipher: WifiHwCipher::Gcmp256 { key_idx: 0 },
            msix_vector,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            bind_count: 0,
            detach_count: 0,
        }
    }
}

impl ZeroCopyDmaHw for QcomWcn7851ZcLeaf {
    type RxDesc = WifiZcRxDesc;
    type TxDesc = WifiZcTxDesc;
    const RING_LEN: usize = WIFI_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        if let Some(regs) = self.regs {
            let r = &self.desc.reg_map;
            regs.write64_lo_hi(r.tx_ring_lo_reg, tx_ring_iova);
            regs.write64_lo_hi(r.rx_ring_lo_reg, rx_ring_iova);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        WifiZcRxDesc::empty_for_iova(buf_iova)
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len.saturating_sub(desc.payload_offset),
            offset: desc.payload_offset,
            csum_good: !desc.hw_decrypted || desc.crypto_ok,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        let mut txd = WifiZcTxDesc::empty();
        txd.buf_iova = buf_iova;
        txd.len = len;
        txd
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.rx_doorbell_reg, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.tx_doorbell_reg, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(regs) = self.regs {
            regs.write32(
                self.desc.reg_map.irq_mask_reg,
                QCOM_PCIE_INTR_ENABLE_VAL | (1u32 << (self.msix_vector & 15)),
            );
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.irq_mask_reg, self.desc.reg_map.irq_disable_val);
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

impl WifiZcHw for QcomWcn7851ZcLeaf {
    fn chip_descriptor(&self) -> &'static WifiChipDescriptor {
        self.desc
    }

    fn hw_cipher(&self) -> WifiHwCipher {
        self.cipher
    }

    fn hw_set_cipher(&mut self, cipher: WifiHwCipher) {
        self.cipher = cipher;
    }

    fn hw_encode_txd(
        &self,
        buf_iova: u64,
        len: u16,
        mlo_link_id: u8,
        tid: u8,
        cipher: WifiHwCipher,
    ) -> WifiZcTxDesc {
        let (cipher_tag, hw_encrypt) = match cipher {
            WifiHwCipher::None => (0, false),
            WifiHwCipher::Ccmp128 { .. } => (1, true),
            WifiHwCipher::Gcmp128 { .. } => (2, true),
            WifiHwCipher::Gcmp256 { .. } => (3, true),
        };
        let mut txd = WifiZcTxDesc::empty();
        txd.buf_iova = buf_iova;
        txd.len = len;
        txd.mlo_link_id = mlo_link_id;
        txd.tid = tid;
        txd.cipher_tag = cipher_tag;
        txd.hw_encrypt = hw_encrypt;
        // Qualcomm HAL_TCL / HTT data TX descriptor (`0x17CB`, encap=RAW_80211, tid, crypto_tag).
        txd.silicon_txd[0..2].copy_from_slice(&0x17CBu16.to_le_bytes());
        txd.silicon_txd[2..4].copy_from_slice(&len.to_le_bytes());
        let tcl_word = (len as u32) | (0x01 << 24) | ((cipher_tag as u32) << 28);
        txd.silicon_txd[8..12].copy_from_slice(&tcl_word.to_le_bytes());
        txd.silicon_txd[12] = mlo_link_id;
        txd.silicon_txd[13] = tid;
        txd
    }

    fn hw_inject_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    fn hw_bind_count(&self) -> usize {
        self.bind_count
    }

    fn hw_detach_count(&self) -> usize {
        self.detach_count
    }
}
