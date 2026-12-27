#![no_std]

//! AMD RDNA/CDNA `rocjitsu` AQL command processor & AMDGCN `.hsaco` CRTP accelerator driver.

pub mod amdgcn;
pub mod aql_exec;
pub mod device;
pub mod regs;

pub use aql_exec::{
    HSA_PACKET_TYPE_AGENT_DISPATCH, HSA_PACKET_TYPE_BARRIER_AND, HSA_PACKET_TYPE_BARRIER_OR,
    HSA_PACKET_TYPE_INVALID, HSA_PACKET_TYPE_KERNEL_DISPATCH, HsaAqlPacket,
    LOOM_FASTPATH_KERNEL_THRESHOLD, LOOM_OP_FILL_RGBA, LOOM_OP_SCALE_ADD_F32, LOOM_OP_VEC_ADD_U32,
    LoomKernArgs,
};
pub use device::{RocjitsuSimDevice, RocjitsuSimHw, new_strix_halo_engine};
pub use regs::{
    IVSHMEM_PCI_DEVICE_ID, IVSHMEM_PCI_VENDOR_ID, IVSHMEM_REG_DOORBELL, IVSHMEM_REG_INTRMASK,
    IVSHMEM_REG_INTRSTATUS, IVSHMEM_REG_IVPOSITION, ROCJITSU_MAX_VMOS, ROCJITSU_SHM_MAGIC,
    RocjitsuPciBridge, RocjitsuShmRingHeader,
};
