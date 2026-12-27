#![no_std]

//! Linear UEFI GOP framebuffer display console driver (`uefi-gop`).

mod font;
pub mod framebuffer;

use kernel_driver_kit::console_crtp::ConsoleEngine;
use runtime_abi::FramebufferInfo;

pub use framebuffer::{GopConsole, GopHw};

/// Clears the linear GOP framebuffer to `bg_rgb` and wraps it in a `ConsoleEngine`.
pub fn new_console(fb: FramebufferInfo, bg_rgb: u32) -> GopConsole {
    let mut hw = GopHw::new(fb);
    hw.clear(bg_rgb);
    ConsoleEngine::new(hw)
}
