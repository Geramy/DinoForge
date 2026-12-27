#![no_std]

//! Modern VirtIO 1.0+ PCI MMIO block leaf driver (`BlockEngine<VirtioBlkHw, D>`).

pub mod device;
pub mod regs;

pub use device::{VirtioBlkDevice, VirtioBlkHw, bind_engine};
pub use regs::{
    QUEUE_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtioBlkReqHeader, VirtqAvail,
    VirtqDesc, VirtqUsed, VirtqUsedElem,
};
