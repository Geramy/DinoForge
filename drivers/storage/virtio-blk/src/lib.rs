#![no_std]

//! Modern VirtIO 1.0+ PCI MMIO block leaf driver (`BlockEngine<VirtioBlkHw, D>`).

pub mod device;
mod multi;
pub mod regs;
pub mod zc_virtio_blk;

pub use device::{VirtioBlkDevice, VirtioBlkHw, bind_engine};
pub use regs::{
    QUEUE_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH,
    VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTQ_AVAIL_F_NO_INTERRUPT, VIRTQ_DESC_F_NEXT,
    VIRTQ_DESC_F_WRITE, VirtioBlkReqHeader, VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem,
};
pub use zc_virtio_blk::*;
