#![no_std]

//! Native Pure Rust Qualcomm Adreno 8xx (810 & 830 Gen8) Kernel Driver (`AccelEngine<Adreno810Hw, D>`).
//!
//! Descriptor-driven Gen8 GPU core sharing 100% of the GMU/CP/SMMU/PM4/ring engine across:
//! - **Adreno 810** (Motorola Edge 70 Fusion `SM7635` / `volcano`, 2-slice, 4 SP, 1050 MHz)
//! - **Adreno 830** (Samsung Galaxy S25 Ultra `SM-S938W`/`SM-S938B`, Snapdragon 8 Elite
//!   `SM8750-AC`, 3-slice, 12 SP, 1200 MHz, hardware ray tracing)
//!
//! Modules:
//! - `profiles`: Declarative `Adreno8xxDescriptor`, `ADRENO_810_DESC`, `ADRENO_830_DESC`
//! - `pm4`: Qualcomm Adreno CP Type-4 and Type-7 PM4 packet encoders + 64B-aligned ring buffer
//! - `smmu`: Qualcomm `kgsl-smmu` ARM SMMUv3/v2 context-bank 4 KiB page-table allocator & TLB flush
//! - `gmu`: Adreno 8xx GMU (`GX`/`CX` rails, OPP tables up to 1200 MHz, HFI queues) & `kgsl-3d0` regs
//! - `code_object`: Loom-emitted `A810` / `A830` compute shader code-object parser & IEEE 802.3 CRC32 validator
//! - `device`: `Adreno810Hw` / `Adreno830Hw`, `Adreno810Device<D>` / `Adreno830Device<D>`,
//!   `new_adreno_810_engine`, `new_adreno830`, real DMA ring submission & fence readback.

pub mod code_object;
pub mod device;
pub mod gmu;
pub mod pm4;
pub mod profiles;
pub mod smmu;
pub mod zc_adreno;

pub use code_object::*;
pub use device::*;
pub use profiles::*;
pub use zc_adreno::*;
