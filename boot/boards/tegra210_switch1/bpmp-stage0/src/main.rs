//! Bare-metal ARMv4T (`ARM7TDMI`) BPMP Stage-0 IRAM payload for Nintendo Switch 1 (`T210`/`T210B01`).
//!
//! Fits strictly inside `0x4001_0000..0x4002_F800` (`<= 126 KiB`), performs real Tegra X1 cold-boot
//! hardware bringup (UART-A, CAR/PMC, I2C5->MAX77620 PMIC, PLLMB+EMC/MC LPDDR4/4X training,
//! SDMMC1 pinmux + GPIO_E4 3.3V power + LDO2), loads `/EFI/DINOFORGE/STAGE1.BIN` from microSD
//! directly into DRAM at `0x8008_0000`, validates the `ARMd` Stage-1 header, releases CCPLEX
//! Cortex-A57 Core 0 in AArch64 EL3, and halts BPMP cleanly.

#![no_std]
#![no_main]

mod bringup;
mod dram;
mod entry;
mod recovery;
#[path = "../../src/recovery_contract.rs"]
#[allow(dead_code)]
mod recovery_contract;
#[path = "../../src/recovery_mailbox.rs"]
#[allow(dead_code)]
mod recovery_mailbox;
mod sd_load;
mod sdmmc;

use core::panic::PanicInfo;

use bringup::{
    CCPLEX_ENTRY_PHYS, bringup_base_clocks_and_resets, bringup_pmic,
    bringup_sdmmc1_pins_power_and_clocks, detect_soc_and_strap, halt_bpmp, launch_ccplex_aarch64,
    mark_rcm_recovery_scratch, uart_init_and_banner, uart_put_hex32, uart_puts,
};
use dram::bringup_dram;
use sd_load::load_stage1_from_sd;

#[unsafe(no_mangle)]
pub extern "C" fn bpmp_main() -> ! {
    uart_init_and_banner();

    bringup_base_clocks_and_resets();

    let (soc_rev, strap_id) = detect_soc_and_strap();
    uart_puts("[DINOBOOT-BPMP] SoC=");
    uart_puts(soc_rev.as_str());
    uart_puts(" strap=0x");
    uart_put_hex32(strap_id as u32);
    uart_puts("\r\n");

    if let Err(err) = bringup_pmic() {
        fatal_halt("PMIC", err);
    }

    if let Err(err) = bringup_dram(soc_rev, strap_id) {
        fatal_halt("DRAM", err);
    }

    if let Err(err) = bringup_sdmmc1_pins_power_and_clocks() {
        fatal_halt("SDMMC1-PWR", err);
    }

    let stage1_bytes = match load_stage1_from_sd(CCPLEX_ENTRY_PHYS) {
        Ok(sz) => sz,
        Err(err) => fatal_halt("SDMMC1/FAT32", err),
    };

    uart_puts("[DINOBOOT-BPMP] STAGE1.BIN loaded @0x");
    uart_put_hex32(CCPLEX_ENTRY_PHYS);
    uart_puts(" len=0x");
    uart_put_hex32(stage1_bytes);
    uart_puts(" -> CCPLEX AA64\r\n");

    let recovery_session = recovery::initialize();
    launch_ccplex_aarch64(CCPLEX_ENTRY_PHYS);
    recovery::monitor(recovery_session)
}

fn fatal_halt(stage: &str, err: &str) -> ! {
    uart_puts("[DINOBOOT-BPMP] FATAL ");
    uart_puts(stage);
    uart_puts(": ");
    uart_puts(err);
    uart_puts("\r\n");
    mark_rcm_recovery_scratch();
    halt_bpmp()
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    uart_puts("[DINOBOOT-BPMP] PANIC\r\n");
    mark_rcm_recovery_scratch();
    halt_bpmp()
}
