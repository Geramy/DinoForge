#![no_std]

pub mod boot_info;
pub mod syscall;
pub mod types;

pub use boot_info::{BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo};
pub use syscall::{
    GfxSurfaceBlitAbi, WIN_EV_CLOSE, WIN_EV_FOCUS, WIN_EV_KEY_BACKSPACE, WIN_EV_KEY_CHAR,
    WIN_EV_KEY_ENTER, WIN_EV_MOUSE_BUTTON, WIN_EV_MOUSE_MOVE, WIN_EV_NONE, WIN_EV_OSK_HEIGHT,
    WIN_EV_RESIZE, WIN_EV_TOUCH_DOWN, WIN_EV_TOUCH_MOVE, WIN_EV_TOUCH_PINCH, WIN_EV_TOUCH_UP,
    WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WIN_MOD_SWYPE, WindowEventMsg,
    WindowHandleAbi, WindowPresentMsg,
};
pub use types::{
    AbiSlice, EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryKind,
    MemoryRegion, PixelFormat,
};
