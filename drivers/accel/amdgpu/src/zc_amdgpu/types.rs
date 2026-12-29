use crate::queues::{HsaAqlDispatchPacket};
use kernel_driver_kit::zc_dma_crtp::{
    ZcDmaError, 
    
    ZcTxSubmission, 
};
use kernel_hal::{
    HalError, 
};

/// Default AMD GPU zero-copy P2P / SDMA ring depth.
pub const AMDGPU_ZC_RING_LEN: usize = 16;

/// Peer endpoint participating in an AMD GPU zero-copy / P2P transfer.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdGpuP2pPeerKind {
    NicRxPayload = 1,
    NvmeLoomShaderTensor = 2,
    HostUnifiedVmo = 3,
}

/// Errors returned by zero-copy AMD GPU operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdGpuZcError {
    Dma(ZcDmaError),
    VramBarOutOfRange,
    UnalignedTransfer,
    GpuVmMapFailed,
}

impl From<ZcDmaError> for AmdGpuZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for AmdGpuZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// RX descriptor slot for GPU VRAM -> Host/NIC/NVMe zero-copy P2P SDMA page-flip transfers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AmdGpuZcRxDesc {
    pub sdma_copy: [u32; 7],
    pub sdma_fence: [u32; 4],
    pub p2p_bar_addr: u64,
    pub dst_iova: u64,
    pub len: u16,
    pub offset: u16,
    pub peer: AmdGpuP2pPeerKind,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AmdGpuZcRxDesc>() * AMDGPU_ZC_RING_LEN <= 4096);

/// TX descriptor slot for Host/NIC/NVMe VMO -> GPU VRAM P2P RDMA & Loom AQL shader dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AmdGpuZcTxDesc {
    pub sdma_copy: [u32; 7],
    pub sdma_fence: [u32; 4],
    pub aql: HsaAqlDispatchPacket,
    pub src_iova: u64,
    pub vram_bar_addr: u64,
    pub len: u16,
    pub peer: AmdGpuP2pPeerKind,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AmdGpuZcTxDesc>() * AMDGPU_ZC_RING_LEN <= 4096);

/// Result of submitting a zero-copy P2P or unified-memory GPU DMA transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmdGpuP2pTxSubmission {
    pub dma: ZcTxSubmission,
    pub peer: AmdGpuP2pPeerKind,
    pub vram_bar_addr: u64,
    pub fence_seq: u64,
    pub host_cpu_bytes_copied: u64,
}

