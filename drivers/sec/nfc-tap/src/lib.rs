#![no_std]

//! Bare-metal NXP SN220 / SN110T NFC + eSE Controller & EMV Tap-to-Pay Driver (`drv-nfc-tap`)
//! for Qualcomm SM7635 (`marvel` / Motorola Edge 70 Fusion).
//!
//! - **NCI v2.0 Framing (`nci`)**: `CORE_RESET`, `CORE_INIT`, `RF_DISCOVER_MAP`, `RF_DISCOVER`, `DATA`
//! - **EMV Tap-to-Pay (`emv`)**: ISO 14443-4 PPSE/AID/GPO ARQC engine with Class-A Vault arming
//! - **NDEF & OOB Handoff (`ndef`)**: URI/Text codecs + Bluetooth/Wi-Fi WSC OOB tap-to-pair
//! - **Hardware & Controller (`device`)**: QUPv3 GENI I2C master + `NxpSn220Hw` + `NfcController`
//!
//! Pure `#![no_std]`, zero `dyn`, zero `#[cfg(target_arch)]`, static CRTP dispatch only.

pub mod device;
pub mod emv;
pub mod nci;
pub mod ndef;

pub use device::{
    GENI_I2C_IRQ_ARB_LOST, GENI_I2C_IRQ_BUS_PROTO, GENI_I2C_IRQ_CMD_DONE, GENI_I2C_IRQ_ERRORS,
    GENI_I2C_IRQ_NACK, GENI_I2C_OP_READ, GENI_I2C_OP_WRITE, GENI_I2C_RX_TRANS_LEN,
    GENI_I2C_SCL_COUNTERS, GENI_I2C_SLAVE_SHIFT, GENI_I2C_TX_TRANS_LEN, GENI_M_CMD0,
    GENI_M_IRQ_CLEAR, GENI_M_IRQ_ENABLE, GENI_M_IRQ_STATUS, GENI_RX_FIFO_STATUS, GENI_RX_FIFON,
    GENI_SER_M_CLK_CFG, GENI_TX_FIFON, I2cBus, NXP_NFCC_MFG_ID, NXP_SN220_I2C_ADDR, NfcController,
    NfcHw, NfcState, NxpSn220Hw, QupGeniI2cMaster, SM7635_QUPV3_NFC_I2C_BASE,
};
