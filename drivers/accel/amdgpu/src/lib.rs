#![no_std]

//! Native Pure Rust CRTP AMD GPU Ring-0 Driver (`AccelEngine<AmdGpuHw, D>`).
//!
//! Production-grade `#![no_std]` driver targeting AMD RDNA 1–4 (`gfx1151` Strix Halo
//! 40-CU unified LPDDR5X, `gfx1201` RDNA 4) and CDNA 1–4 (`gfx908`..`gfx950`):
//! - `ip_discovery`: Real AMD IP Discovery v2/v4 binary table parser (`IP_DISCOVERY_SIG`,
//!   offset-10 binary checksum, 128 IP slots, `read_discovery_from_vram`)
//! - `firmware`: Real Linux `linux-firmware/amdgpu/*.bin` IEEE 802.3 CRC32 validator,
//!   extended headers (`gfx_v2_0`, `mes_v1_0`, `rlc_v2_2`, `psp_v2_0`), and PSP C2P boot sequencer
//! - `gpuvm`: Real physical DMA-backed 4-level GMC v11/v12 page-table manager (>1 MiB mappings,
//!   real root `PDB2` programming, `VM_INVALIDATE_ENG17_ACK` polling)
//! - `queues`: Exact 64B HSA AQL dispatch, 256B MES `ADD_QUEUE`, `V11ComputeMqd` / `Gfx9ComputeMqd`,
//!   SDMA v6/v7 & IH 32B IV entry codecs
//! - `mes`: RDNA/CDNA architectural capability & family profiles, ring constants, and staged
//!   pipeline config/report definitions
//! - `device`: `AmdGpuHw`, `AmdGpuDevice<D>`, `DriverMeta`, `AccelHw`, `bind_engine`, and
//!   `init_hardware_pipeline` bare-metal bringup sequence.

pub mod device;
pub mod firmware;
pub mod gpuvm;
pub mod ip_discovery;
pub mod mes;
pub mod queues;
pub mod zc_amdgpu;

pub use device::*;
pub use mes::*;
pub use zc_amdgpu::*;
