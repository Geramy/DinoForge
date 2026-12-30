//! Bare-metal AArch64 Stage-1 DinoBoot bootloader for Nintendo Switch 1 (`T210` / `T210B01`).
//!
//! Executes on CCPLEX Cortex-A57 Core 0 at `0x8008_0000` (or QEMU `virt` for diagnostic/ramdisk
//! verification), brings up Tegra X1 silicon (`CAR`/`PMC`/`MAX77620`/`EMC`/`MC`/`SDMMC1`/`DC0`+`DSI`
//! /`GICv2`), runs `BootStageCore` to load and Tier-0-verify `/EFI/DINOFORGE/KERNEL.ELF`, builds
//! 4-level AArch64 HHDM page tables, and transfers control via `handoff::jump_to_kernel`.

#![no_std]
#![no_main]

extern crate alloc;

mod alloc_bump;
mod el3_monitor;
mod entry;
mod handoff;
mod profiles;

use boot_board_tegra210_switch1::devices::display::{
    DC_CMD_DISPLAY_COMMAND, DC_DISP_CTRL_MODE_C_DISPLAY, DC_DISP_CTRL_MODE_MASK,
    DC_WINBUF_START_ADDR,
};
use boot_board_tegra210_switch1::devices::fb_console::{
    COLOR_HEADER_BG, COLOR_TEXT_CYAN, FbConsole,
};
use boot_board_tegra210_switch1::devices::regs::{
    APB_MISC_GP_HIDREV, UART_LSR, UART_LSR_THRE, UART_THR_RBR,
};
use boot_board_tegra210_switch1::{Tegra210Board, TegraAuxMmio, format_dram_opp_summary};
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, SocRevision,
};
use boot_stage_core::core::{BootStageCore, BootStageOutcome};
use boot_stage_core::fdt::FdtView;
use boot_stage_core::pki_verify::BootVerifyStatus;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use kernel_driver_kit::mmio::MmioRegion;
use profiles::SWITCH1_BOOT_CONFIG;
use runtime_abi::{EarlyUartKind, SWITCH1_BOOT_LOG_PHYS_BASE, append_raw_boot_log_ring};

// Tegra X1 (`T210` / `T210B01`) auxiliary MMIO controller base addresses.
const TEGRA_FLOW_BASE: u64 = 0x6000_7000;
const TEGRA_SB_BASE: u64 = 0x6000_C200;
const TEGRA_APB_MISC_BASE: u64 = 0x7000_0000;
const TEGRA_FUSE_BASE: u64 = 0x7000_F800;
const TEGRA_GICD_BASE: u64 = 0x5004_1000;
const TEGRA_GICC_BASE: u64 = 0x5004_2000;
const TEGRA_UARTA_BASE: u64 = 0x7000_6000;

// QEMU `virt` PL011 fallback base and register offsets.
const QEMU_PL011_BASE: u64 = 0x0900_0000;
const PL011_DR: u64 = 0x00;
const PL011_FR: u64 = 0x18;
const PL011_FR_TXFF: u32 = 1 << 5;

// Stage-1 physical page-allocation pool for ELF segments, page tables, and BootInfo.
const TEGRA_POOL_PHYS_BASE: u64 = 0x8400_0000;
const STAGE1_POOL_BYTES: usize = 64 * 1024 * 1024;

// Active early UART state used by diagnostics and `#[panic_handler]`.
const UART_KIND_NONE: u8 = 0;
const UART_KIND_NS16550: u8 = 1;
const UART_KIND_PL011: u8 = 2;

static ACTIVE_UART_BASE: AtomicU64 = AtomicU64::new(0);
static ACTIVE_UART_KIND: AtomicU8 = AtomicU8::new(UART_KIND_NONE);
static FB_CONSOLE_READY: AtomicBool = AtomicBool::new(false);

struct SyncFbCell(UnsafeCell<FbConsole>);
unsafe impl Sync for SyncFbCell {}
static FB_CONSOLE: SyncFbCell = SyncFbCell(UnsafeCell::new(FbConsole::new(core::ptr::null_mut())));

fn attach_fb_console(fb_phys: u64, already_active: bool) {
    if fb_phys == 0 || FB_CONSOLE_READY.load(Ordering::Acquire) {
        return;
    }
    let con = unsafe { &mut *FB_CONSOLE.0.get() };
    *con = FbConsole::new(fb_phys as *mut u32);
    if already_active {
        con.set_cursor(0, 10);
        con.draw_divider("--- Stage-1 AArch64 EL1 (Tegra X1) ---");
    } else {
        con.clear();
        con.draw_header_banner(
            "DinoForgeOS Stage-1 AArch64  |  Nintendo Switch 1",
            COLOR_HEADER_BG,
            COLOR_TEXT_CYAN,
        );
    }
    FB_CONSOLE_READY.store(true, Ordering::Release);
}

fn try_attach_existing_tegra_fb() {
    let dc = MmioRegion::new(SWITCH1_BOOT_CONFIG.dc_base);
    let dc_cmd = dc.read32(DC_CMD_DISPLAY_COMMAND);
    let fb_phys = dc.read32(DC_WINBUF_START_ADDR) as u64;
    if (dc_cmd & DC_DISP_CTRL_MODE_MASK) == DC_DISP_CTRL_MODE_C_DISPLAY && fb_phys != 0 {
        attach_fb_console(fb_phys, true);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformKind {
    Tegra210,
    QemuVirt,
}

fn uart_write_byte(base: u64, kind: u8, b: u8) {
    if base == 0 || kind == UART_KIND_NONE {
        return;
    }
    let uart = MmioRegion::new(base);
    match kind {
        UART_KIND_PL011 => {
            for _ in 0..10_000 {
                if (uart.read32(PL011_FR) & PL011_FR_TXFF) == 0 {
                    break;
                }
            }
            uart.write32(PL011_DR, b as u32);
        }
        UART_KIND_NS16550 => {
            for _ in 0..10_000 {
                if (uart.read32(UART_LSR) & UART_LSR_THRE) != 0 {
                    break;
                }
            }
            uart.write32(UART_THR_RBR, b as u32);
        }
        _ => {}
    }
}

fn fb_log_only(msg: &str) {
    if FB_CONSOLE_READY.load(Ordering::Acquire) {
        unsafe { (*FB_CONSOLE.0.get()).write_str(msg) };
    }
}

fn early_log(msg: &str) {
    let base = ACTIVE_UART_BASE.load(Ordering::Relaxed);
    let kind = ACTIVE_UART_KIND.load(Ordering::Relaxed);
    if kind == UART_KIND_NS16550 {
        unsafe {
            append_raw_boot_log_ring(SWITCH1_BOOT_LOG_PHYS_BASE as *mut u8, msg.as_bytes(), true);
        }
        fb_log_only(msg);
    }
    for b in msg.bytes() {
        if b == b'\n' {
            uart_write_byte(base, kind, b'\r');
        }
        uart_write_byte(base, kind, b);
    }
}

fn probe_platform(fdt: Option<FdtView<'_>>) -> (PlatformKind, u64, u8) {
    if let Some(view) = fdt {
        if let Some(uart) = view.find_uart() {
            match uart.kind {
                EarlyUartKind::Pl011Mmio => {
                    return (PlatformKind::QemuVirt, uart.base, UART_KIND_PL011);
                }
                EarlyUartKind::Ns16550Mmio => {
                    return (PlatformKind::Tegra210, uart.base, UART_KIND_NS16550);
                }
                _ => {}
            }
        }
        if let Some(model) = view.root_model()
            && model.contains("virt")
        {
            return (PlatformKind::QemuVirt, QEMU_PL011_BASE, UART_KIND_PL011);
        }
    }

    // No QEMU PL011 FDT found: probe Tegra210 APB_MISC_GP_HIDREV safely.
    let hidrev = MmioRegion::new(TEGRA_APB_MISC_BASE).read32(APB_MISC_GP_HIDREV);
    if hidrev != 0 {
        (PlatformKind::Tegra210, TEGRA_UARTA_BASE, UART_KIND_NS16550)
    } else {
        (PlatformKind::QemuVirt, QEMU_PL011_BASE, UART_KIND_PL011)
    }
}

fn boot_tegra210(fdt_ptr: u64, uart_base: u64) -> ! {
    early_log("[DINOBOOT-STAGE1] platform=tegra210 attaching DRAM + SDMMC1/DC0/DSI/GICv2\n");

    let aux = TegraAuxMmio {
        flow_base: TEGRA_FLOW_BASE,
        sb_base: TEGRA_SB_BASE,
        apb_misc_base: TEGRA_APB_MISC_BASE,
        fuse_base: TEGRA_FUSE_BASE,
        gicd_base: TEGRA_GICD_BASE,
        gicc_base: TEGRA_GICC_BASE,
        uart_base,
        fdt_phys: fdt_ptr,
        pool_phys_base: TEGRA_POOL_PHYS_BASE,
        pool_host_ptr: core::ptr::null_mut(),
        pool_bytes: STAGE1_POOL_BYTES,
        live_uart: true,
        execute_kernel_jump: true,
    };

    let mut board = Tegra210Board::new(&SWITCH1_BOOT_CONFIG, aux)
        .with_uart_kind(EarlyUartKind::Ns16550Mmio)
        .with_fb_log_hook(fb_log_only);
    let report = match board.attach_from_dram() {
        Ok(r) => r,
        Err(err) => {
            early_log("[DINOBOOT-STAGE1] FATAL: DRAM attach / peripheral bringup failed: ");
            early_log(err);
            early_log("\n");
            halt_cpu();
        }
    };
    if let Some(fb) = report.framebuffer {
        attach_fb_console(fb.phys_base, false);
        early_log("[DINOBOOT-STAGE1] Display & SDMMC1 ready -> loading KERNEL.ELF\n");
    }
    if let Some(opp_table) = board.dram_opp_table() && FB_CONSOLE_READY.load(Ordering::Acquire) {
        let mut line_buf = [0u8; 128];
        let summary = format_dram_opp_summary(report.soc_rev, opp_table, &mut line_buf);
        unsafe { (*FB_CONSOLE.0.get()).write_str(summary) };
    }

    let mut core = BootStageCore::new(board);
    match core.boot() {
        Ok(BootStageOutcome::JumpedToKernel(summary)) => {
            match summary.verify_outcome.status {
                BootVerifyStatus::Verified => {
                    early_log("[boot/pki] Tier-0 ECDSA P-384 signature VERIFIED\n");
                    early_log("[DINOBOOT-STAGE1] HHDM mapped -> executing AArch64 kernel handoff\n");
                }
                BootVerifyStatus::UnlockedDev => {
                    early_log("[boot/pki] UnlockedDev (UNVERIFIED developer image)\n");
                    early_log("[DINOBOOT-STAGE1] HHDM mapped -> executing AArch64 kernel handoff\n");
                }
            }
            unsafe { handoff::jump_to_kernel(&summary.jump_args) }
        }
        Ok(BootStageOutcome::ChainloadedRecovery) => {
            early_log("[DINOBOOT-STAGE1] Recovery chainload requested; halting\n");
            halt_cpu();
        }
        Err(err) => {
            early_log("[DINOBOOT-STAGE1] FATAL: BootStageCore failed: ");
            early_log(err);
            early_log("\n");
            halt_cpu();
        }
    }
}

fn boot_qemu_virt(fdt_ptr: u64, fdt: Option<FdtView<'_>>, uart_base: u64) -> ! {
    early_log("[DINOBOOT-STAGE1] platform=qemu-virt PL011 diagnostic online\n");

    let Some(view) = fdt else {
        early_log("[DINOBOOT-STAGE1] QEMU virt: no FDT/initrd attached; diagnostic boot complete\n");
        halt_cpu();
    };
    let Some(initrd) = view.chosen_initrd() else {
        early_log("[DINOBOOT-STAGE1] QEMU virt: no initrd FAT32 image attached; diagnostic boot complete\n");
        halt_cpu();
    };

    let ram = view.memory_regions().into_iter().next();
    let dram_base = ram.map(|r| r.base).unwrap_or(0x4000_0000);
    let dram_size = ram.map(|r| r.size).unwrap_or(1024 * 1024 * 1024);
    let dram_end = dram_base.saturating_add(dram_size);

    // If QEMU `-kernel` loaded us at `0x4008_0000` (RAM base + 512 KiB) and RAM covers
    // our linked base `0x8008_0000` + page pool, self-relocate once to `0x8008_0000` so
    // all static `.rodata` pointers in `BootStageCore` resolve natively.
    let (runtime_base, link_base, copy_len) = handoff::image_load_bounds();
    if runtime_base != link_base && dram_end >= TEGRA_POOL_PHYS_BASE + STAGE1_POOL_BYTES as u64 {
        early_log("[DINOBOOT-STAGE1] Relocating QEMU -kernel image to linked 0x8008_0000...\n");
        unsafe { handoff::relocate_and_restart(runtime_base, link_base, copy_len, fdt_ptr) };
    }

    let dram_size_mib = (dram_size / (1024 * 1024)).max(256) as u32;
    let pool_phys = if runtime_base == link_base {
        TEGRA_POOL_PHYS_BASE
    } else {
        (dram_base + 0x0400_0000) & !0xFFF
    };

    let qemu_cfg = BootStageConfig {
        profile_id: "nintendo-switch-1-qemu",
        soc_rev: SocRevision::Generic,
        memory_training: BootMemoryTrainingConfig {
            enabled: false,
            dram_base,
            max_size_mib: dram_size_mib,
            strap_gpio_base: 0,
            strap_mask: 0,
            init_khz: 0,
            target_khz: 0,
        },
        display: BootDisplayConfig::disabled(),
        pmic: BootPmicConfig::disabled(),
        storage: BootStorageConfig {
            kind: BootStorageKind::Ramdisk,
            bus_width: 0,
            max_khz: 0,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        },
        ..BootStageConfig::DEFAULT
    };

    let mut aux = TegraAuxMmio::empty();
    aux.uart_base = uart_base;
    aux.fdt_phys = fdt_ptr;
    aux.pool_phys_base = pool_phys;
    aux.pool_bytes = STAGE1_POOL_BYTES;
    aux.live_uart = false;
    aux.execute_kernel_jump = true;

    let disk = unsafe { core::slice::from_raw_parts(initrd.base as *const u8, initrd.size as usize) };
    let board = Tegra210Board::new(&qemu_cfg, aux)
        .with_uart_kind(EarlyUartKind::Pl011Mmio)
        .with_storage_image(disk);
    let mut core = BootStageCore::new(board);
    match core.boot() {
        Ok(BootStageOutcome::JumpedToKernel(summary)) => {
            match summary.verify_outcome.status {
                BootVerifyStatus::Verified => {
                    early_log("[DINOBOOT-STAGE1] QEMU virt Tier-0 verified & mapped -> executing AArch64 kernel handoff\n");
                }
                BootVerifyStatus::UnlockedDev => {
                    early_log("[DINOBOOT-STAGE1] QEMU virt UnlockedDev (UNVERIFIED) & mapped -> executing AArch64 kernel handoff\n");
                }
            }
            unsafe { handoff::jump_to_kernel(&summary.jump_args) }
        }
        Ok(BootStageOutcome::ChainloadedRecovery) => {
            early_log("[DINOBOOT-STAGE1] QEMU virt: recovery chainload requested; halting\n");
            halt_cpu();
        }
        Err(err) => {
            early_log("[DINOBOOT-STAGE1] FATAL: QEMU virt BootStageCore failed: ");
            early_log(err);
            early_log("\n");
            halt_cpu();
        }
    }
}

/// Rust Stage-1 entry invoked from `_start` in EL1h with `fdt_ptr` from `x0`.
#[unsafe(no_mangle)]
pub extern "C" fn stage1_main(fdt_ptr: u64) -> ! {
    let fdt = if fdt_ptr != 0 && (fdt_ptr & 0x3) == 0 {
        unsafe { FdtView::from_raw_ptr(fdt_ptr as *const u8).ok() }
    } else {
        None
    };

    let (platform, uart_base, uart_kind) = probe_platform(fdt);
    ACTIVE_UART_BASE.store(uart_base, Ordering::Relaxed);
    ACTIVE_UART_KIND.store(uart_kind, Ordering::Relaxed);
    if platform == PlatformKind::Tegra210 {
        try_attach_existing_tegra_fb();
    }

    early_log("[DINOBOOT-STAGE1] AArch64 EL1 online\n");

    match platform {
        PlatformKind::Tegra210 => boot_tegra210(fdt_ptr, uart_base),
        PlatformKind::QemuVirt => boot_qemu_virt(fdt_ptr, fdt, uart_base),
    }
}

#[cold]
fn halt_cpu() -> ! {
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}

struct EarlyLogWriter;
impl fmt::Write for EarlyLogWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result { early_log(s); Ok(()) }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    let mut w = EarlyLogWriter;
    let _ = write!(w, "[DINOBOOT-STAGE1] PANIC: {}", info.message());
    if let Some(loc) = info.location() { let _ = write!(w, " ({}:{})", loc.file(), loc.line()); }
    early_log("\n");
    halt_cpu()
}
