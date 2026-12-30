#![no_std]

//! Linear UEFI GOP / early-boot framebuffer display console driver (`uefi-gop`).

mod font;
pub mod framebuffer;

use kernel_driver_kit::console_crtp::ConsoleEngine;
use runtime_abi::FramebufferInfo;

pub use framebuffer::{FbRotation, GopConsole, GopConsoleConfig, GopHw};

/// Clears the linear GOP framebuffer to `bg_rgb` and wraps it in a `ConsoleEngine`.
pub fn new_console(fb: FramebufferInfo, bg_rgb: u32) -> GopConsole {
    new_console_with_config(
        fb,
        GopConsoleConfig {
            bg_rgb,
            rotation: FbRotation::Deg0,
            preserve_existing: false,
            draw_header: false,
        },
    )
}

/// Creates a rotation-aware framebuffer early-boot console with platform-specified settings.
pub fn new_console_with_config(fb: FramebufferInfo, cfg: GopConsoleConfig) -> GopConsole {
    let mut hw = GopHw::with_config(fb, cfg);
    if !cfg.preserve_existing {
        hw.clear(cfg.bg_rgb);
        if cfg.draw_header {
            hw.draw_header_bar("DinoForgeOS Kernel  |  Early Boot Console");
        }
    }
    ConsoleEngine::new(hw)
}
