#![no_std]

//! Bare-metal Qualcomm SM7635 PMIC GLink (`soc:qcom,pmic_glink`), Motorola 68W TurboPower
//! Charger (`soc:mmi,charger`), LRA Haptics, OLED Brightness, and Hardware Key Decoder
//! (`PmicEngine<QcomPmicHw>`) for Motorola Edge 70 Fusion (`marvel`).
//!
//! Features:
//! - Pure `#![no_std]`, arch-neutral (no arch conditionals, static CRTP dispatch only).
//! - CRTP `PmicHw: DriverMeta` leaf trait + `PmicEngine<H: PmicHw>`.
//! - Real Qualcomm PMIC GLink RPM/GLINK wire framing (`PmicGlinkHdr`):
//!   - `BATTMGR` (owner `32778`): battery SoC %, voltage mV, current mA, temperature 0.1 C.
//!   - `UCSI` (owner `32779`): USB-C PD power/data role, negotiated voltage/current, PPS state.
//!   - `ALTMODE` (owner `32780`): DisplayPort over USB-C SVID, lane mode, orientation, HPD.
//! - Motorola 68W TurboPower charger control (`soc:mmi,charger`): current limit, JEITA + thermal
//!   throttling curve, charge-pump activation, fast-charge tier reporting.
//! - LRA Haptics Motor (`Tap`, `Click`, `DoubleClick`, `Ring`, `Error`).
//! - 12-bit OLED Display Brightness (`0..=4095`) with MIPI DCS `0x51` WRDISBV encoding.
//! - PMIC `pmic_pwrkey` + `pmic_resin` + TLMM `gpio-keys` hardware button event decoder.

pub mod glink;
pub mod power_modes;

pub use glink::*;
pub use power_modes::*;
