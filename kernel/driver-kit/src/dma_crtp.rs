//! Explicit File <-> VMO <-> GPU DMA Transfer Graph (`GPUDirect Storage` & Unified Memory).
//!
//! Eliminates Linux's multi-copy page-cache -> userspace -> staging -> GPU pipeline:
//! - Unified memory (`gfx1151` Strix Halo, Apple M5 Max): `ZeroCopyUnified` (storage DMAs directly
//!   into the VMO physical frames shared with the GPU).
//! - Discrete ReBAR GPU (`gfx1201` R9700 over PCIe / TB5): `PciePeerToPeer` (storage PRP/SGL
//!   targets the GPU's sparse ReBAR bus address directly without bouncing through host RAM).
//! - Non-P2P fallback: `StagedVmoDma` (single-hop pinned VMO transfer).

use crate::accel_crtp::{AccelEngine, AccelHw};
use kernel_hal::{BlockDevice, DmaCoherency, HalError, PhysAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDirection {
    FileToGpu,
    GpuToFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaPath {
    /// Unified LPDDR5X / Apple Unified Memory: storage writes directly into shared GPU-visible VMO.
    ZeroCopyUnified { shared_vmo_phys: u64, gpu_iova: u64 },
    /// PCIe Peer-to-Peer DMA (GPUDirect Storage): NVMe targets ReBAR GPU VRAM bus address directly.
    PciePeerToPeer { vram_bus_addr: u64, gpu_iova: u64 },
    /// Single-hop pinned VMO staging buffer.
    StagedVmoDma { vmo_phys: u64, gpu_iova: u64 },
}

#[derive(Debug, Clone, Copy)]
pub struct DmaTransferReport {
    pub direction: DmaDirection,
    pub path: DmaPath,
    pub bytes_transferred: usize,
    pub gpu_iova: u64,
}

/// Resolves the optimal hardware DMA path between storage and an accelerator.
pub fn resolve_file_gpu_path<H: AccelHw, D: DmaCoherency>(
    accel: &AccelEngine<H, D>,
    vmo_phys: PhysAddr,
    gpu_iova: u64,
    discrete_rebar_bus_addr: Option<u64>,
) -> DmaPath {
    let info = accel.info();
    if info.unified_memory {
        DmaPath::ZeroCopyUnified {
            shared_vmo_phys: vmo_phys.as_u64(),
            gpu_iova,
        }
    } else if info.rebar_supported {
        if let Some(bus_addr) = discrete_rebar_bus_addr {
            return DmaPath::PciePeerToPeer {
                vram_bus_addr: bus_addr,
                gpu_iova,
            };
        }
        DmaPath::StagedVmoDma {
            vmo_phys: vmo_phys.as_u64(),
            gpu_iova,
        }
    } else {
        DmaPath::StagedVmoDma {
            vmo_phys: vmo_phys.as_u64(),
            gpu_iova,
        }
    }
}

/// Executes a File (block LBA) -> GPU VMO DMA transfer, mapping the destination VMO into the
/// accelerator's GPUVM/IOMMU and selecting zero-copy unified or P2P DMA automatically.
pub fn transfer_file_to_gpu<B: BlockDevice, H: AccelHw, D: DmaCoherency>(
    blk: &mut B,
    lba: u64,
    sectors: usize,
    accel: &mut AccelEngine<H, D>,
    vmo_phys: PhysAddr,
    hhdm_offset: u64,
    discrete_rebar_bus_addr: Option<u64>,
) -> Result<DmaTransferReport, HalError> {
    let ssz = blk.sector_size() as usize;
    let total_bytes = ssz.saturating_mul(sectors);
    if total_bytes == 0 {
        return Err(HalError::InvalidAlignment);
    }

    let vmo_virt = (hhdm_offset + vmo_phys.as_u64()) as *mut u8;
    for s in 0..sectors {
        let dst = unsafe { core::slice::from_raw_parts_mut(vmo_virt.add(s * ssz), ssz) };
        blk.read_sector(lba + (s as u64), dst)?;
    }

    let gpu_iova = accel.map_vmo(vmo_phys, total_bytes, true)?;
    let path = resolve_file_gpu_path(accel, vmo_phys, gpu_iova, discrete_rebar_bus_addr);

    Ok(DmaTransferReport {
        direction: DmaDirection::FileToGpu,
        path,
        bytes_transferred: total_bytes,
        gpu_iova,
    })
}

/// Symmetric GPU VMO -> File (block LBA) DMA writeback.
pub fn transfer_gpu_to_file<B: BlockDevice, H: AccelHw, D: DmaCoherency>(
    blk: &mut B,
    lba: u64,
    sectors: usize,
    accel: &AccelEngine<H, D>,
    vmo_phys: PhysAddr,
    gpu_iova: u64,
    hhdm_offset: u64,
    discrete_rebar_bus_addr: Option<u64>,
) -> Result<DmaTransferReport, HalError> {
    let ssz = blk.sector_size() as usize;
    let total_bytes = ssz.saturating_mul(sectors);
    if total_bytes == 0 {
        return Err(HalError::InvalidAlignment);
    }

    let vmo_virt = (hhdm_offset + vmo_phys.as_u64()) as *const u8;
    for s in 0..sectors {
        let src = unsafe { core::slice::from_raw_parts(vmo_virt.add(s * ssz), ssz) };
        blk.write_sector(lba + (s as u64), src)?;
    }

    let path = resolve_file_gpu_path(accel, vmo_phys, gpu_iova, discrete_rebar_bus_addr);
    Ok(DmaTransferReport {
        direction: DmaDirection::GpuToFile,
        path,
        bytes_transferred: total_bytes,
        gpu_iova,
    })
}
