//! Profile-driven `#![no_std]` NVIDIA Tegra X1 (`T210` / `T210B01`) DinoBoot board crate.
//!
//! Provides standalone BPMP `ARMv4T` payload emission (`build_switch1_payload`), Tegra X1
//! hardware bring-up (`CAR`/`PMC`/`MAX77620`/`MC`/`EMC`/`SDMMC1`/`DC0`+`MIPI-DSI`),
//! minimal EL3->EL1 / PSCI / GICv2 init, and `Tegra210Board` (`impl PlatformBootBoard`).

#![no_std]

extern crate alloc;

pub mod board;
pub mod bpmp_payload;
pub mod devices;
pub mod el3_psci;
pub mod panic_report;
pub mod sysconfig_handoff;

pub use board::{Tegra210Board, TegraAuxMmio, TegraBringupReport};
pub use bpmp_payload::{
    ARMV4T_BRANCH_OVER_HEADER, PAYLOAD_FLAG_HEKATE_COMPAT, PAYLOAD_FLAG_STAGE1_AARCH64,
    PAYLOAD_FLAG_STANDALONE_RCM, SWITCH1_HEADER_TOTAL_SIZE, SWITCH1_PAYLOAD_MAGIC,
    SWITCH1_PAYLOAD_VERSION, Switch1PayloadConfig, Switch1PayloadHeader, build_switch1_payload,
    emit_armv4t_bpmp_stub, parse_switch1_payload,
};
pub use devices::car_pmc::{CarPmcController, CarPmcMmioConfig};
pub use devices::display::TegraDisplay;
pub use devices::dram_train::{
    DramTrainBus, HANDHELD_MAX_KHZ, MAX_TRAIN_POLLS, MmioDramTrainBus, MockDramTrainBus,
    SWITCH1_OPP_LADDER_KHZ, TEGRA210_OSC_KHZ, TegraDramOppTrainer, compute_pllm_dividers,
    format_dram_opp_summary,
};
pub use devices::emc_mc::{DramInitResult, EmcMcController};
pub use devices::pmic::{Max77620Pmic, Max77620RailState, TegraI2cController};
pub use devices::sdmmc::TegraSdmmc1;
pub use devices::sdmmc_tuning::{SdmmcSpeedMode, SdmmcTuningResult, select_best_tuning_tap};
pub use el3_psci::{
    El3SysregConfig, Gicv2Init, PsciController, PsciCoreState, PsciMailbox, TEGRA210_CNTFRQ_HZ,
    compute_el3_sysregs,
};
pub use sysconfig_handoff::{SYSCONFIG_HANDOFF_MAGIC, SYSCONFIG_HANDOFF_VADDR, SysConfigBootHandoff};
