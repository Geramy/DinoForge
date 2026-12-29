use crate::regs::{
    QUEUE_SIZE, 
    
};
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcDmaError, 
    ZcRxCompletion, ZcTransportMode, ZcTxSubmission,
    
};
use kernel_hal::{
    HalError, 
    
};

/// Default ring depth matching `QUEUE_SIZE`.
pub const VIRTIO_BLK_ZC_RING_LEN: usize = QUEUE_SIZE as usize;

/// Required IOMMU window bytes when mapping the VirtIO request header/status metadata page
/// alongside RX/TX/ring pages.
pub const fn virtio_zc_required_iova_bytes(ring_len: usize) -> u64 {
    ((ring_len * 2 + 3) * ZC_PAGE_SIZE) as u64
}

/// Zero-copy RX descriptor tracking a VirtIO-blk read slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioBlkZcRxDesc {
    pub buf_iova: u64,
    pub lba: u64,
    pub len: u16,
    pub offset: u16,
    pub hw_crc32c: u32,
    pub has_hw_crc: bool,
    pub status: u8,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<VirtioBlkZcRxDesc>() * VIRTIO_BLK_ZC_RING_LEN <= 4096);

/// Zero-copy TX descriptor tracking a VirtIO-blk write slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioBlkZcTxDesc {
    pub buf_iova: u64,
    pub lba: u64,
    pub len: u16,
    pub status: u8,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<VirtioBlkZcTxDesc>() * VIRTIO_BLK_ZC_RING_LEN <= 4096);

/// Configuration for a zero-copy VirtIO-blk device channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkZcConfig {
    pub mode: ZcTransportMode,
    pub capacity_sectors: u64,
    pub read_only: bool,
    pub flush_supported: bool,
    pub isr_mmio_base: Option<u64>,
    pub queue_index: u16,
}

impl VirtioBlkZcConfig {
    pub const fn detached(capacity_sectors: u64, read_only: bool) -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            capacity_sectors,
            read_only,
            flush_supported: true,
            isr_mmio_base: None,
            queue_index: 0,
        }
    }
}


/// Errors returned by zero-copy VirtIO-blk operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioBlkZcError {
    Dma(ZcDmaError),
    ReadOnlyDevice,
    LbaOutOfBounds,
    CrcMismatch { expected: u32, actual: u32 },
}

impl From<ZcDmaError> for VirtioBlkZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for VirtioBlkZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completion result for a zero-copy VirtIO-blk read / `pread` / `VmoMapFile` demand page-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkZcReadCompletion {
    pub dma: ZcRxCompletion,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
    pub hw_crc_used: bool,
}

/// Submission result for a zero-copy VirtIO-blk write / `pwrite` TX COW-pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkZcWriteSubmission {
    pub dma: ZcTxSubmission,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
}

