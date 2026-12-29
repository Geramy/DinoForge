//! Intel `iwlwifi` (AX210/BE200/Wi-Fi 8) Zero-Copy CRTP Silicon Leaf (`IntelWifiZcLeaf`).

use crate::profiles::{PCI_VENDOR_INTEL, WifiChipDescriptor, lookup_by_name, lookup_pci};
use crate::zc_wifi::{WIFI_ZC_RING_LEN, WifiHwCipher, WifiZcHw, WifiZcRxDesc, WifiZcTxDesc};
use drv_pci::{PciBdf, PciDevice};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{ZcIrqStatus, ZcRxMeta, ZcTransportMode, ZcTxFlags, ZeroCopyDmaHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Intel `iwlwifi` `CSR_INT_MASK` enable value (`FH_TX | SW_RX | HW_ERR | FH_RX`).
pub const IWL_CSR_INT_MASK_ENABLE: u32 = 0x8001_0003;

/// Per-chip Intel Wi-Fi 6E/7/8 zero-copy CRTP leaf.
pub struct IntelWifiZcLeaf {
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

impl DriverMeta for IntelWifiZcLeaf {
    const NAME: &'static str = "iwlwifi-zc";
    const KIND: DriverKind = DriverKind::Network;
}

impl IntelWifiZcLeaf {
    pub fn new_detached(device_id: u16, msix_vector: u32) -> Self {
        let probe = PciDevice {
            bdf: PciBdf {
                segment: 0,
                bus: 0,
                device: 0,
                function: 0,
            },
            vendor_id: PCI_VENDOR_INTEL,
            device_id,
            class_code: 0x02,
            subclass: 0x80,
            prog_if: 0,
            header_type: 0,
            bars: [None; 6],
            has_msi: true,
            has_msix: true,
            rebar_caps: [None; 6],
            rebar_count: 0,
        };
        let desc = lookup_pci(&probe)
            .unwrap_or_else(|| lookup_by_name("iwlwifi-be200").expect("iwlwifi-be200 descriptor"));
        Self::from_descriptor(desc, msix_vector)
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

impl ZeroCopyDmaHw for IntelWifiZcLeaf {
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
                IWL_CSR_INT_MASK_ENABLE | (1u32 << (self.msix_vector & 15)),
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

impl WifiZcHw for IntelWifiZcLeaf {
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
        let (sec_ctl, cipher_tag, hw_encrypt) = match cipher {
            WifiHwCipher::None => (0u8, 0u8, false),
            WifiHwCipher::Ccmp128 { key_idx } => (0x02 | ((key_idx & 0x3) << 6), 1, true),
            WifiHwCipher::Gcmp128 { key_idx } => (0x04 | ((key_idx & 0x3) << 6), 2, true),
            WifiHwCipher::Gcmp256 { key_idx } => (0x05 | ((key_idx & 0x3) << 6), 3, true),
        };
        let mut txd = WifiZcTxDesc::empty();
        txd.buf_iova = buf_iova;
        txd.len = len;
        txd.mlo_link_id = mlo_link_id;
        txd.tid = tid;
        txd.cipher_tag = cipher_tag;
        txd.hw_encrypt = hw_encrypt;
        // Intel `iwl_tx_cmd` prefix: cmd_tag(0x8086), len, tx_flags, rate_n_flags, sec_ctl.
        txd.silicon_txd[0..2].copy_from_slice(&0x8086u16.to_le_bytes());
        txd.silicon_txd[2..4].copy_from_slice(&len.to_le_bytes());
        let tx_flags: u32 = 0x0001 | if hw_encrypt { 0x0010 } else { 0 };
        txd.silicon_txd[8..12].copy_from_slice(&tx_flags.to_le_bytes());
        txd.silicon_txd[12..16].copy_from_slice(&0x0004_000Cu32.to_le_bytes());
        txd.silicon_txd[16] = sec_ctl;
        txd.silicon_txd[17] = tid;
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
