use crate::devices::amd_xdna2::{
    MPNPU_PUB_FENCE_HI, MPNPU_PUB_FENCE_LO, MPNPU_PUB_SEC_INTR, MPNPU_SRAM_X2I_MAILBOX_0,
    XdnaErtPacket,
};
use crate::devices::apple_ane::{
    ANE_IRQ_STAT, ANE_IRQ_TQ_DONE, ANE_L2_CFG, ANE_L2_CFG_ENABLE_DEFAULT, ANE_TD_BASE_HI,
    ANE_TD_BASE_LO, ANE_TQ_ENQUEUE,
};
use crate::devices::qcom_hexagon::{FastRpcInvokeHdr, IPCC_SEND_CDSP, fastrpc_scalars};
use crate::profiles::{NpuChipDescriptor, NpuTransport};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcDmaError, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, 
};

/// Default NPU zero-copy tensor/command ring depth.
pub const NPU_ZC_RING_LEN: usize = 16;

/// Unified-memory vs discrete PCIe BAR P2P aperture configuration for `NpuZeroCopyHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuPeerMode {
    UnifiedMemorySmmuDart,
    PcieBarP2pRdma { bar_phys: u64, bar_size: u64 },
}

/// Peer data source feeding an NPU tensor / Loom shader DMA queue.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuPeerSource {
    NicRxTensor = 1,
    NvmeLoomWeights = 2,
    UnifiedAppTensor = 3,
}

/// Errors returned by zero-copy universal NPU operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuZcError {
    Dma(ZcDmaError),
    BarApertureOutOfRange,
    InvalidPeerMode,
}

impl From<ZcDmaError> for NpuZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for NpuZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// RX completion descriptor slot for NPU inference output page-flipped straight into user VMO.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NpuZcRxDesc {
    pub buf_iova: u64,
    pub peer_bar_addr: u64,
    pub len: u16,
    pub fence_val: u64,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<NpuZcRxDesc>() * NPU_ZC_RING_LEN <= 4096);

/// TX submission descriptor slot carrying real ERT / FastRPC / ANE TD command descriptors.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NpuZcTxDesc {
    pub ert: XdnaErtPacket,
    pub fastrpc: FastRpcInvokeHdr,
    pub buf_iova: u64,
    pub peer_bar_addr: u64,
    pub len: u16,
    pub peer: NpuPeerSource,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<NpuZcTxDesc>() * NPU_ZC_RING_LEN <= 4096);

/// Submission summary for zero-copy NPU tensor DMA (`0` host CPU copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuTensorTxSubmission {
    pub dma: ZcTxSubmission,
    pub peer: NpuPeerSource,
    pub peer_bar_addr: u64,
    pub fence_val: u64,
    pub host_cpu_bytes_copied: u64,
}

/// Silicon leaf implementing `ZeroCopyDmaHw` across AMD XDNA 2, Apple ANE, and Qualcomm Hexagon.
pub struct NpuZeroCopyHw {
    pub(super) desc: &'static NpuChipDescriptor,
    pub(super) peer_mode: NpuPeerMode,
    pub(super) mode: ZcTransportMode,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) next_fence: u64,
    pub(super) last_seen_hw_fence: u64,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for NpuZeroCopyHw {
    const NAME: &'static str = "npu-universal-zc";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl NpuZeroCopyHw {
    pub const fn new_detached(desc: &'static NpuChipDescriptor, peer_mode: NpuPeerMode) -> Self {
        Self {
            desc,
            peer_mode,
            mode: ZcTransportMode::DetachedMock,
            mmio: None,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            next_fence: 1,
            last_seen_hw_fence: 0,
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

    #[inline]
    pub const fn descriptor(&self) -> &'static NpuChipDescriptor {
        self.desc
    }

    #[inline]
    pub const fn peer_mode(&self) -> NpuPeerMode {
        self.peer_mode
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    pub(super) fn alloc_fence(&mut self) -> u64 {
        let f = self.next_fence;
        self.next_fence = self.next_fence.saturating_add(1);
        f
    }

    fn write_cmd_and_doorbell(
        &self,
        cmd_iova: u64,
        len: u32,
        fence_val: u64,
        tail: u16,
    ) {
        let Some(mmio) = self.mmio else {
            return;
        };
        match self.desc.transport {
            NpuTransport::AmdXdnaErtPcie => {
                let pkt = XdnaErtPacket::new_execbuf(0xFFFF_FFFF, cmd_iova, len, fence_val);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0, pkt.opcode);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 4, pkt.count);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 8, pkt.state);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 12, pkt.cu_mask);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 16, pkt.cmd_iova as u32);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 20, (pkt.cmd_iova >> 32) as u32);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 24, pkt.fence_val as u32);
                mmio.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 28, (pkt.fence_val >> 32) as u32);
                mmio.write32(MPNPU_PUB_SEC_INTR, tail as u32);
            }
            NpuTransport::AppleRtkitMmio => {
                mmio.write32(ANE_L2_CFG, ANE_L2_CFG_ENABLE_DEFAULT);
                mmio.write32(ANE_TD_BASE_LO, cmd_iova as u32);
                mmio.write32(ANE_TD_BASE_HI, (cmd_iova >> 32) as u32);
                mmio.write32(ANE_TQ_ENQUEUE, tail as u32);
            }
            NpuTransport::QcomFastRpcNspMmio => {
                mmio.write32(self.desc.regs.cmd_iova_lo_offset, cmd_iova as u32);
                mmio.write32(self.desc.regs.cmd_iova_hi_offset, (cmd_iova >> 32) as u32);
                mmio.write32(self.desc.regs.cmd_len_offset, len);
                mmio.write32(IPCC_SEND_CDSP, tail as u32);
            }
        }
    }
}

impl ZeroCopyDmaHw for NpuZeroCopyHw {
    type RxDesc = NpuZcRxDesc;
    type TxDesc = NpuZcTxDesc;

    const RING_LEN: usize = NPU_ZC_RING_LEN;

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
        if let Some(mmio) = self.mmio {
            match self.desc.transport {
                NpuTransport::AmdXdnaErtPcie => {
                    mmio.write32(self.desc.regs.cmd_iova_lo_offset, tx_ring_iova as u32);
                    mmio.write32(
                        self.desc.regs.cmd_iova_hi_offset,
                        (tx_ring_iova >> 32) as u32,
                    );
                }
                NpuTransport::AppleRtkitMmio => {
                    mmio.write32(ANE_L2_CFG, ANE_L2_CFG_ENABLE_DEFAULT);
                    mmio.write32(ANE_TD_BASE_LO, tx_ring_iova as u32);
                    mmio.write32(ANE_TD_BASE_HI, (tx_ring_iova >> 32) as u32);
                }
                NpuTransport::QcomFastRpcNspMmio => {
                    mmio.write32(self.desc.regs.cmd_iova_lo_offset, tx_ring_iova as u32);
                    mmio.write32(
                        self.desc.regs.cmd_iova_hi_offset,
                        (tx_ring_iova >> 32) as u32,
                    );
                }
            }
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        NpuZcRxDesc {
            buf_iova,
            peer_bar_addr: 0,
            len: ZC_PAGE_SIZE as u16,
            fence_val: 0,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        NpuZcTxDesc {
            ert: XdnaErtPacket::new_execbuf(0xFFFF_FFFF, buf_iova, len as u32, 0),
            fastrpc: FastRpcInvokeHdr {
                handle: 1,
                sc: fastrpc_scalars(0x01, 1, 1),
                cmd_iova: buf_iova,
                cmd_len: len as u32,
                fence: 0,
            },
            buf_iova,
            peer_bar_addr: 0,
            len,
            peer: NpuPeerSource::UnifiedAppTensor,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.write_cmd_and_doorbell(self.rx_ring_iova, ZC_PAGE_SIZE as u32, 0, tail);
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        let fence_val = self.next_fence.saturating_sub(1);
        self.write_cmd_and_doorbell(self.tx_ring_iova, ZC_PAGE_SIZE as u32, fence_val, tail);
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(mmio) = self.mmio {
            match self.desc.transport {
                NpuTransport::AmdXdnaErtPcie => {
                    let fence_val = (mmio.read32(MPNPU_PUB_FENCE_LO) as u64)
                        | ((mmio.read32(MPNPU_PUB_FENCE_HI) as u64) << 32);
                    if fence_val > self.last_seen_hw_fence {
                        self.last_seen_hw_fence = fence_val;
                        st.rx_ready = true;
                        st.tx_done = true;
                        st.raw_cause |= fence_val as u32;
                    }
                }
                NpuTransport::AppleRtkitMmio => {
                    let irq = mmio.read32(ANE_IRQ_STAT);
                    if (irq & ANE_IRQ_TQ_DONE) != 0 {
                        mmio.write32(ANE_IRQ_STAT, irq);
                        st.rx_ready = true;
                        st.tx_done = true;
                        st.raw_cause |= irq;
                    }
                }
                NpuTransport::QcomFastRpcNspMmio => {
                    let fence_val = (mmio.read32(self.desc.regs.fence_lo_offset) as u64)
                        | ((mmio.read32(self.desc.regs.fence_hi_offset) as u64) << 32);
                    if fence_val > self.last_seen_hw_fence {
                        self.last_seen_hw_fence = fence_val;
                        st.rx_ready = true;
                        st.tx_done = true;
                        st.raw_cause |= fence_val as u32;
                    }
                }
            }
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.mmio = None;
        self.detach_count += 1;
    }
}

