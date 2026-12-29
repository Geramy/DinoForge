#![no_std]

//! Universal Declarative "Descriptor + Knobs" PCIe 3.0+ Ethernet Driver (`drv-eth-universal`).
//!
//! Covers EVERY standard 1G / 2.5G / 5G / 10G / 25G / 40G / 100G / 200G / 400G PCIe 3.0/4.0/5.0
//! Ethernet controller & SmartNIC through ONE compact engine + declarative `EthChipDescriptor` table:
//!   1. **NVIDIA / Mellanox** (`0x15B3`): ConnectX-4/Lx, ConnectX-5, ConnectX-6/Dx/Lx, ConnectX-7 / BlueField-3 (10–400GbE, RoCEv2, GPUDirect P2P, ASAP² HW L3 Routing/NAT, Inline IPsec/TLS)
//!   2. **Intel** (`0x8086`): I210/I211/I219 (1G), I225/I226 (2.5G), X540/X550/82599 (10G), X710/XL710/XXV710 (10/25/40G), E810/E823 (25/100G, RoCEv2 + iWARP + DDP HW Routing)
//!   3. **Realtek** (`0x10EC`): RTL8168/8111 (1G), RTL8125 (2.5G), RTL8126 (5G)
//!   4. **Broadcom** (`0x14E4`): NetXtreme BCM5720/5762 (1G), NetXtreme-E BCM57414/57416 (10/25G), BCM57504/57508/57608 Thor 2 (100/200/400G, RoCEv2 + TruFlow HW Routing + GPUDirect)
//!   5. **QLogic / Marvell FastlinQ** (`0x1077`): QL41000 (10/25G), QL45000 (40/50/100G, RoCEv2 + iWARP + HW L3/Switchdev)
//!   6. **Marvell / Aquantia** (`0x1D6A`): AQC107 / AQC113 (10G desktop/workstation)
//!   7. **Chelsio** (`0x1425`): Terminator T5/T6/T7 (10–400G, iWARP/RoCEv2 + TOE + Inline IPsec/TLS + HW Routing TCAM)
//!   8. **AMD / Solarflare** (`0x1924` / `0x10EE`): XtremeScale X2522 / Alveo EF100 (10/25/100G kernel-bypass + HW flow steering + RoCEv2)
//!
//! Adding any new NIC takes ~25 lines of hardware constants (PCI IDs, link speed, offloads,
//! MMIO register offsets, and AdminQ transport style). ALL DMA ring setup, hardware L3 routing/NAT
//! rule programming, RDMA QP creation & GPUDirect P2P work-request submission, inline crypto
//! knobs, and `NetDevice` bridging into VPP + Protocol Studio live ONCE here.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

pub mod offload;
pub mod profiles;
pub mod rings;
pub mod zc_eth;

pub use profiles::*;
pub use rings::*;
pub use zc_eth::*;
