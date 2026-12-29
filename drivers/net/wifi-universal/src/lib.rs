#![no_std]

//! Universal Declarative "Descriptor + Knobs" Wi-Fi 5/6/6E/7/8 Driver (`drv-wifi-universal`).
//!
//! Instead of writing six separate 40,000-line vendor drivers, EVERY 2015–2026+ PCIe Wi-Fi card
//! (Intel, Qualcomm Atheros, MediaTek, Realtek, Broadcom, Marvell/NXP) is described by a ~25-line
//! `const WifiChipDescriptor` containing:
//!   1. PCI Vendor/Device IDs + Wi-Fi generation/bands/MLO capability
//!   2. Firmware blob path under `firmware/wifi/...`
//!   3. MMIO register offsets (`WifiRegKnobs`)
//!   4. DMA ring + TX/RX header layout & command-wire framing (`WifiDmaKnobs` + `CmdTransport`)
//!
//! ALL shared logic — PCIe BAR0 MMIO binding, 64B-aligned CMD/TX/RX DMA ring allocation,
//! firmware DMA staging/boot, control-plane knob encoding (`scan`, `set_channel`, `associate`,
//! `install_key`, `enable_mlo`, `set_tx_power`, `set_reg_domain`), TX/RX vendor header
//! framing/unframing, and CRTP `WifiEngine<WifiPciDevice>` integration — lives ONCE here.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

pub mod devices;
pub mod firmware;
pub mod profiles;
pub mod rings;
pub mod zc_wifi;

pub use devices::*;
pub use firmware::*;
pub use profiles::*;
pub use rings::*;
pub use zc_wifi::*;
