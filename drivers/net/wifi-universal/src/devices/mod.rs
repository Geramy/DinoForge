//! Per-chip Wi-Fi 6E/7/8 zero-copy CRTP silicon leaves (`ZeroCopyDmaHw` + `WifiZcHw`).

pub mod apple_n1;
pub mod brcmfmac;
pub mod intel;
pub mod qcom_wcn7851;

pub use apple_n1::{APPLE_N1_IRQ_MASK_ENABLE, AppleN1ZcLeaf};
pub use brcmfmac::{BRCM_PCIE_MB_INTMASK_ENABLE, BrcmfmacZcLeaf};
pub use intel::{IWL_CSR_INT_MASK_ENABLE, IntelWifiZcLeaf};
pub use qcom_wcn7851::{QCOM_PCIE_INTR_ENABLE_VAL, QcomWcn7851ZcLeaf};
