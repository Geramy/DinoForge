//! ABI layout & syscall number stability tests for `runtime-abi`.

use runtime_abi::syscall::{
    Errno, GfxSurfaceBlitAbi, PROT_R, PROT_W, PROT_X, SEEK_CUR, SEEK_END, SEEK_SET, SpawnExDesc,
    SyscallNr, WIN_EV_CLOSE, WIN_EV_FOCUS, WIN_EV_KEY_BACKSPACE, WIN_EV_KEY_CHAR, WIN_EV_KEY_ENTER,
    WIN_EV_MOUSE_BUTTON, WIN_EV_MOUSE_MOVE, WIN_EV_NONE, WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE,
    WIN_EV_TOUCH_DOWN, WIN_EV_TOUCH_MOVE, WIN_EV_TOUCH_PINCH, WIN_EV_TOUCH_UP, WIN_FLAG_BGR8,
    WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WindowEventMsg, WindowHandleAbi, WindowPresentMsg,
};

#[test]
fn new_native_syscalls_and_constants_have_exact_abi_values() {
    assert_eq!(SyscallNr::TaskWait as u64, 14);
    assert_eq!(SyscallNr::ThreadCreate as u64, 15);
    assert_eq!(SyscallNr::VmoMapFile as u64, 23);
    assert_eq!(SyscallNr::ThreadJoin as u64, 26);
    assert_eq!(SyscallNr::TaskSpawnEx as u64, 27);
    assert_eq!(SyscallNr::FaultHandlerRegister as u64, 28);
    assert_eq!(SyscallNr::PipeCreate as u64, 38);
    assert_eq!(SyscallNr::FsSeek as u64, 59);
    assert_eq!(SyscallNr::FsTruncate as u64, 60);
    assert_eq!(SyscallNr::FsGetCwd as u64, 61);
    assert_eq!(SyscallNr::FsChdir as u64, 62);
    assert_eq!(SyscallNr::GfxBlitLayer as u64, 76);

    // Existing syscall numbers untouched
    assert_eq!(SyscallNr::DebugWrite as u64, 0);
    assert_eq!(SyscallNr::FutexWake as u64, 13);
    assert_eq!(SyscallNr::VmoCreate as u64, 16);
    assert_eq!(SyscallNr::DevList as u64, 24);
    assert_eq!(SyscallNr::ChannelCreate as u64, 32);
    assert_eq!(SyscallNr::FenceWait as u64, 37);
    assert_eq!(SyscallNr::FsOpen as u64, 48);
    assert_eq!(SyscallNr::FsSnapshot as u64, 58);
    assert_eq!(SyscallNr::AccelQuery as u64, 64);

    assert_eq!(SEEK_SET, 0);
    assert_eq!(SEEK_CUR, 1);
    assert_eq!(SEEK_END, 2);
    assert_eq!(PROT_R, 1);
    assert_eq!(PROT_W, 2);
    assert_eq!(PROT_X, 4);
    assert_eq!(Errno::Fault as isize, -14);

    // SpawnExDesc C ABI layout: 6 x u64 (48B) + 3 x u32 (12B) + 4B tail pad = 64B, align 8
    assert_eq!(core::mem::align_of::<SpawnExDesc>(), 8);
    assert_eq!(core::mem::size_of::<SpawnExDesc>(), 64);
}

#[test]
fn window_handle_and_gfx_blit_abi_layouts_match_c_header() {
    assert_eq!(WIN_FLAG_BGR8, 1);
    assert_eq!(WIN_FLAG_LOOM_GPU, 2);
    assert_eq!(WIN_FLAG_GLASS_CHROME, 4);

    assert_eq!(WIN_EV_NONE, 0);
    assert_eq!(WIN_EV_KEY_CHAR, 1);
    assert_eq!(WIN_EV_KEY_ENTER, 2);
    assert_eq!(WIN_EV_KEY_BACKSPACE, 3);
    assert_eq!(WIN_EV_MOUSE_MOVE, 4);
    assert_eq!(WIN_EV_MOUSE_BUTTON, 5);
    assert_eq!(WIN_EV_TOUCH_DOWN, 6);
    assert_eq!(WIN_EV_TOUCH_MOVE, 7);
    assert_eq!(WIN_EV_TOUCH_UP, 8);
    assert_eq!(WIN_EV_TOUCH_PINCH, 9);
    assert_eq!(WIN_EV_RESIZE, 10);
    assert_eq!(WIN_EV_FOCUS, 11);
    assert_eq!(WIN_EV_CLOSE, 12);
    assert_eq!(WIN_EV_OSK_HEIGHT, 13);

    // GfxSurfaceBlitAbi: 8 x u32 (32B) + 1 x u64 (8B) = 40B, align 8
    assert_eq!(core::mem::size_of::<GfxSurfaceBlitAbi>(), 40);
    assert_eq!(core::mem::align_of::<GfxSurfaceBlitAbi>(), 8);
    assert_eq!(core::mem::offset_of!(GfxSurfaceBlitAbi, src_pixels_va), 32);

    // WindowHandleAbi: 12 x u32 = 48B, align 4
    assert_eq!(core::mem::size_of::<WindowHandleAbi>(), 48);
    assert_eq!(core::mem::align_of::<WindowHandleAbi>(), 4);
    assert_eq!(core::mem::offset_of!(WindowHandleAbi, form_factor), 44);

    // WindowEventMsg: 6 x u32 (24B) + 1 x u64 (8B) = 32B, align 8
    assert_eq!(core::mem::size_of::<WindowEventMsg>(), 32);
    assert_eq!(core::mem::align_of::<WindowEventMsg>(), 8);
    assert_eq!(core::mem::offset_of!(WindowEventMsg, timestamp_ns), 24);

    // WindowPresentMsg: 8 x u32 = 32B, align 4
    assert_eq!(core::mem::size_of::<WindowPresentMsg>(), 32);
    assert_eq!(core::mem::align_of::<WindowPresentMsg>(), 4);
    assert_eq!(core::mem::offset_of!(WindowPresentMsg, frame_seq), 28);
}
