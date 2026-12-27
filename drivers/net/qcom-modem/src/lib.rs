#![no_std]

//! Qualcomm SM7635 (`M7635`) 5G NR / LTE Cellular Modem, Voice Calling, SMS & IPA Driver
//! (`drv-qcom-modem`).
//!
//! - **QRTR v1 (`qrtr`)**: Qualcomm IPC Router framing & service discovery
//! - **QMI (`qmi`)**: QMUX + TLV codecs for `WDS`, `DMS`, `NAS` (plus re-exports of `voice_sms`)
//! - **Voice / SMS / SIM (`voice_sms`)**: Voice call state machine, 3GPP SMS PDU, Dual-SIM/eSIM UIM
//! - **IPA v5 (`ipa`)**: Qualcomm IPA GSI TX/RX DMA rings + QMAP v5 + checksum offload (`NetDevice`)
//! - **Device (`device`)**: `QcomModem` / `QcomModemEngine`, `QcomModemHw`, `ModemIrqEvent`
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

pub mod device;
pub mod ipa;
pub mod qmi;
pub mod qrtr;
pub mod voice_sms;

pub use device::{
    MODEM_BASEBAND_ID, MODEM_IRQ_DATA_RX, MODEM_IRQ_INCOMING_CALL, MODEM_IRQ_INCOMING_SMS,
    MODEM_IRQ_SIGNAL_CHANGED, ModemIrqEvent, QcomModem, QcomModemEngine, QcomModemHw,
    SM7635_IPA_PHYS_BASE, classify_irq_bits,
};
