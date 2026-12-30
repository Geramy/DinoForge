//! ABI layout & syscall number stability tests for `runtime-abi`.

use runtime_abi::syscall::{
    AF_INET, AF_UNIX, ChildExtraFdDesc, DF_F_DUPFD_CLOEXEC_RO, EFD_CLOEXEC, EFD_NONBLOCK,
    EFD_SEMAPHORE, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLERR, EPOLLET,
    EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLPRI, EPOLLRDHUP, EpollEvent, Errno,
    F_ADD_SEALS, F_GET_SEALS, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
    FS_MODE_VALID, FS_OPEN_CREATE, FS_OPEN_EXCL, FS_OPEN_READ, FS_OPEN_TRUNC, FS_OPEN_WRITE,
    GfxSurfaceBlitAbi, MADV_DONTNEED, MADV_FREE, MADV_NORMAL, MAP_ANON, MAP_ANONYMOUS, MAP_FIXED,
    MAP_PRIVATE, MAP_SHARED, MAX_SCM_RIGHTS, MAX_SPAWN_EXTRA_FDS, MFD_ALLOW_SEALING, MFD_CLOEXEC,
    MSG_DONTWAIT, MSG_PEEK, PERM_KIND_AUDIO, PERM_KIND_CAMERA,
    PERM_KIND_LISTEN, PERM_KIND_SYSCONFIG, PERM_OP_ALLOW, PERM_OP_DENY, PERM_OP_REMOVE_DENY,
    PERM_OP_REVOKE, PROT_NONE, PROT_R, PROT_W, PROT_X, PermGrantOpAbi, SCM_RIGHTS, SEEK_CUR,
    SEEK_END, SEEK_SET, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM,
    SOL_SOCKET, STDIO_CAP_CLOSED, STDIO_KIND_CONSOLE, STDIO_KIND_DEVNULL, STDIO_KIND_FILE,
    STDIO_KIND_PIPE, STDIO_KIND_PTY, STDIO_KIND_SOCKET, SYSCONFIG_APPLY_REBOOT_REQUIRED,
    SYSCONFIG_STATUS_BOOT_LKG_FALLBACK, SYSCONFIG_STATUS_HW_RO_MAPPED,
    SYSCONFIG_STATUS_REBOOT_REQUIRED, SYSCONFIG_STATUS_SIGNED_VERIFIED, SocketMsgDesc, SpawnExDesc,
    SpawnExFdsDesc, SpawnFdMap, StdioSlotDesc, SysConfigQueryInfo, SyscallNr, WIN_EV_CLOSE,
    WIN_EV_FOCUS,
    WIN_EV_KEY_BACKSPACE, WIN_EV_KEY_CHAR, WIN_EV_KEY_ENTER, WIN_EV_MOUSE_BUTTON,
    WIN_EV_MOUSE_MOVE, WIN_EV_NONE, WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE, WIN_EV_TOUCH_DOWN,
    WIN_EV_TOUCH_MOVE, WIN_EV_TOUCH_PINCH, WIN_EV_TOUCH_UP, WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME,
    WIN_FLAG_LOOM_GPU, WindowEventMsg, WindowHandleAbi, WindowPresentMsg,
};
use runtime_abi::{FramebufferInfo, MemoryRegion};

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
    assert_eq!(Errno::AfNoSupport as isize, -97);
    assert_eq!(MSG_PEEK, 0x2);
    assert_eq!(MSG_DONTWAIT, 0x40);
    assert_eq!(FS_MODE_VALID, 0x1_0000);
    assert_eq!(SyscallNr::FsChmod as u64, 133);
    assert_eq!(SyscallNr::from_u64(133), Some(SyscallNr::FsChmod));
    assert_eq!(SyscallNr::VmoMadvise as u64, 139);
    assert_eq!(SyscallNr::from_u64(139), Some(SyscallNr::VmoMadvise));
    assert_eq!(MADV_NORMAL, 0);
    assert_eq!(MADV_DONTNEED, 4);
    assert_eq!(MADV_FREE, 8);

    // SpawnExDesc / SpawnExFdsDesc / SpawnFdMap / ChildExtraFdDesc C ABI layouts
    assert_eq!(MAX_SPAWN_EXTRA_FDS, 64);
    assert_eq!(core::mem::align_of::<SpawnExDesc>(), 8);
    assert_eq!(core::mem::size_of::<SpawnExDesc>(), 64);
    assert_eq!(core::mem::size_of::<SpawnFdMap>(), 8);
    assert_eq!(core::mem::align_of::<SpawnFdMap>(), 4);
    assert_eq!(core::mem::offset_of!(SpawnFdMap, cap_id), 4);
    assert_eq!(core::mem::size_of::<SpawnExFdsDesc>(), 80);
    assert_eq!(core::mem::align_of::<SpawnExFdsDesc>(), 8);
    assert_eq!(core::mem::offset_of!(SpawnExFdsDesc, base), 0);
    assert_eq!(core::mem::offset_of!(SpawnExFdsDesc, extra_ptr), 64);
    assert_eq!(core::mem::offset_of!(SpawnExFdsDesc, extra_count), 72);
    assert_eq!(core::mem::size_of::<ChildExtraFdDesc>(), 16);
    assert_eq!(core::mem::align_of::<ChildExtraFdDesc>(), 4);
    assert_eq!(core::mem::offset_of!(ChildExtraFdDesc, cap_id), 4);
    assert_eq!(core::mem::offset_of!(ChildExtraFdDesc, kind), 8);
    assert_eq!(core::mem::offset_of!(ChildExtraFdDesc, _pad), 12);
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

#[test]
fn m0_frozen_syscalls_roundtrip_and_new_layouts_match_c_header() {
    let expected: &[(u64, SyscallNr)] = &[
        (0, SyscallNr::DebugWrite),
        (1, SyscallNr::TaskExit),
        (2, SyscallNr::TaskYield),
        (3, SyscallNr::TaskSpawn),
        (4, SyscallNr::ClockNowNs),
        (5, SyscallNr::SleepNs),
        (6, SyscallNr::CoreLeaseAcquire),
        (7, SyscallNr::CoreLeaseRelease),
        (8, SyscallNr::DebugRead),
        (9, SyscallNr::ProcGetArgs),
        (10, SyscallNr::ProcSetTls),
        (11, SyscallNr::ProcGetTls),
        (12, SyscallNr::FutexWait),
        (13, SyscallNr::FutexWake),
        (14, SyscallNr::TaskWait),
        (15, SyscallNr::ThreadCreate),
        (16, SyscallNr::VmoCreate),
        (17, SyscallNr::VmoMap),
        (18, SyscallNr::VmoUnmap),
        (19, SyscallNr::VmoPinDma),
        (20, SyscallNr::DmaMap),
        (21, SyscallNr::DmaRemap),
        (22, SyscallNr::DmaUnmap),
        (23, SyscallNr::VmoMapFile),
        (24, SyscallNr::DevList),
        (25, SyscallNr::DevLookup),
        (26, SyscallNr::ThreadJoin),
        (27, SyscallNr::TaskSpawnEx),
        (28, SyscallNr::FaultHandlerRegister),
        (32, SyscallNr::ChannelCreate),
        (33, SyscallNr::ChannelSend),
        (34, SyscallNr::ChannelRecv),
        (35, SyscallNr::FenceCreate),
        (36, SyscallNr::FenceSignal),
        (37, SyscallNr::FenceWait),
        (38, SyscallNr::PipeCreate),
        (46, SyscallNr::FutexWaitTimeout),
        (47, SyscallNr::TaskGetStdio),
        (48, SyscallNr::FsOpen),
        (49, SyscallNr::FsRead),
        (50, SyscallNr::FsWrite),
        (51, SyscallNr::FsClose),
        (52, SyscallNr::FsStat),
        (53, SyscallNr::FsList),
        (54, SyscallNr::FsMkdir),
        (55, SyscallNr::FsUnlink),
        (56, SyscallNr::FsRename),
        (57, SyscallNr::FsClone),
        (58, SyscallNr::FsSnapshot),
        (59, SyscallNr::FsSeek),
        (60, SyscallNr::FsTruncate),
        (61, SyscallNr::FsGetCwd),
        (62, SyscallNr::FsChdir),
        (64, SyscallNr::AccelQuery),
        (65, SyscallNr::AccelCreateQueue),
        (66, SyscallNr::AccelMapVmo),
        (67, SyscallNr::AccelSubmit),
        (74, SyscallNr::GfxCreateLayer),
        (75, SyscallNr::GfxDestroyLayer),
        (76, SyscallNr::GfxBlitLayer),
        (77, SyscallNr::GfxSetLayerProps),
        (80, SyscallNr::NetInfo),
        (81, SyscallNr::NetDhcp),
        (82, SyscallNr::NetPing),
        (83, SyscallNr::VppStats),
        (84, SyscallNr::DmaFileToGpu),
        (85, SyscallNr::NetTcpExchange),
        (86, SyscallNr::NetSocket),
        (87, SyscallNr::NetConnect),
        (88, SyscallNr::NetSend),
        (89, SyscallNr::NetRecv),
        (90, SyscallNr::NetClose),
        (91, SyscallNr::NetDnsLookup),
        (96, SyscallNr::GfxInfo),
        (97, SyscallNr::GfxSubmit),
        (98, SyscallNr::GfxDrawText),
        (99, SyscallNr::InputPoll),
        (100, SyscallNr::SecStatus),
        (101, SyscallNr::SecUnlockUser),
        (102, SyscallNr::SecLockVault),
        (103, SyscallNr::SecAttest),
        (104, SyscallNr::PermRequest),
        (105, SyscallNr::PermCheck),
        (106, SyscallNr::PermRevokeApp),
        (107, SyscallNr::PermPollPending),
        (108, SyscallNr::PermDecide),
        (109, SyscallNr::VmoProtect),
        (110, SyscallNr::EpollCreate),
        (111, SyscallNr::EpollCtl),
        (112, SyscallNr::EpollWait),
        (113, SyscallNr::EventFd),
        (114, SyscallNr::SocketPair),
        (115, SyscallNr::SocketSendMsg),
        (116, SyscallNr::SocketRecvMsg),
        (117, SyscallNr::SocketBind),
        (118, SyscallNr::SocketListen),
        (119, SyscallNr::SocketAccept),
        (120, SyscallNr::SocketSetOpt),
        (121, SyscallNr::GetRandom),
        (122, SyscallNr::GetPidTid),
        (123, SyscallNr::KillSignal),
        (124, SyscallNr::SocketGetSockName),
        (125, SyscallNr::MmapAnon),
        (126, SyscallNr::PreemptCtlMap),
        (127, SyscallNr::YieldSafePoint),
        (128, SyscallNr::FsFlock),
        (129, SyscallNr::FsLink),
        (130, SyscallNr::SysConfigApply),
        (131, SyscallNr::SysConfigQuery),
        (132, SyscallNr::FsIoctl),
        (133, SyscallNr::FsChmod),
        (134, SyscallNr::PermManage),
        (135, SyscallNr::PermListGrants),
        (136, SyscallNr::FsSendFile),
        (137, SyscallNr::TaskSpawnExFds),
        (138, SyscallNr::TaskGetExtraFds),
        (139, SyscallNr::VmoMadvise),
        (140, SyscallNr::MemfdCreate),
        (141, SyscallNr::FsFcntl),
        (142, SyscallNr::PowerSetMode),
        (143, SyscallNr::PowerGetState),
        (144, SyscallNr::DvfsVote),
    ];

    for &(num, variant) in expected {
        assert_eq!(variant as u64, num);
        assert_eq!(SyscallNr::from_u64(num), Some(variant));
        assert_eq!(SyscallNr::try_from(num), Ok(variant));
    }
    for gap in [29u64, 30, 31, 39, 45, 63, 73, 78, 79, 92, 95, 145, u64::MAX] {
        assert_eq!(SyscallNr::from_u64(gap), None);
        assert_eq!(SyscallNr::try_from(gap), Err(Errno::NoSys));
    }

    assert_eq!(Errno::Perm as isize, -1);
    assert_eq!(Errno::Exist as isize, -17);
    assert_eq!(Errno::IsDir as isize, -21);
    assert_eq!(Errno::TimedOut as isize, -110);
    assert_eq!(FS_OPEN_READ, 1);
    assert_eq!(FS_OPEN_WRITE, 2);
    assert_eq!(FS_OPEN_CREATE, 4);
    assert_eq!(FS_OPEN_TRUNC, 8);
    assert_eq!(FS_OPEN_EXCL, 16);
    assert_eq!(PROT_NONE, 0);
    assert_eq!(MAP_SHARED, 0x01);
    assert_eq!(MAP_PRIVATE, 0x02);
    assert_eq!(MAP_FIXED, 0x10);
    assert_eq!(MAP_ANONYMOUS, 0x20);
    assert_eq!(MAP_ANON, 0x20);
    assert_eq!(MFD_CLOEXEC, 1);
    assert_eq!(MFD_ALLOW_SEALING, 2);
    assert_eq!(F_SEAL_SEAL, 1);
    assert_eq!(F_SEAL_SHRINK, 2);
    assert_eq!(F_SEAL_GROW, 4);
    assert_eq!(F_SEAL_WRITE, 8);
    assert_eq!(F_ADD_SEALS, 1033);
    assert_eq!(F_GET_SEALS, 1034);
    assert_eq!(DF_F_DUPFD_CLOEXEC_RO, 0x4446_524F);

    assert_eq!(EPOLLIN, 0x001);
    assert_eq!(EPOLLPRI, 0x002);
    assert_eq!(EPOLLOUT, 0x004);
    assert_eq!(EPOLLERR, 0x008);
    assert_eq!(EPOLLHUP, 0x010);
    assert_eq!(EPOLLRDHUP, 0x2000);
    assert_eq!(EPOLLONESHOT, 1u32 << 30);
    assert_eq!(EPOLLET, 1u32 << 31);
    assert_eq!(EPOLL_CTL_ADD, 1);
    assert_eq!(EPOLL_CTL_DEL, 2);
    assert_eq!(EPOLL_CTL_MOD, 3);
    assert_eq!(EPOLL_CLOEXEC, 0x80000);

    assert_eq!(EFD_SEMAPHORE, 1);
    assert_eq!(EFD_NONBLOCK, 0x800);
    assert_eq!(EFD_CLOEXEC, 0x80000);

    assert_eq!(AF_UNIX, 1);
    assert_eq!(AF_INET, 2);
    assert_eq!(SOCK_STREAM, 1);
    assert_eq!(SOCK_DGRAM, 2);
    assert_eq!(SOCK_SEQPACKET, 5);
    assert_eq!(SOCK_NONBLOCK, 0x800);
    assert_eq!(SOCK_CLOEXEC, 0x80000);
    assert_eq!(SOL_SOCKET, 1);
    assert_eq!(SCM_RIGHTS, 1);
    assert_eq!(MAX_SCM_RIGHTS, 16);

    // Uniform 16-byte EpollEvent across all architectures
    assert_eq!(core::mem::size_of::<EpollEvent>(), 16);
    assert_eq!(core::mem::align_of::<EpollEvent>(), 8);
    assert_eq!(core::mem::offset_of!(EpollEvent, events), 0);
    assert_eq!(core::mem::offset_of!(EpollEvent, _pad), 4);
    assert_eq!(core::mem::offset_of!(EpollEvent, data), 8);

    // SocketMsgDesc layout
    let ptr_sz = core::mem::size_of::<usize>();
    assert_eq!(core::mem::size_of::<SocketMsgDesc>(), 24 + 2 * ptr_sz);
    assert_eq!(core::mem::align_of::<SocketMsgDesc>(), 8);
    assert_eq!(core::mem::offset_of!(SocketMsgDesc, iov_ptr), 0);
    assert_eq!(core::mem::offset_of!(SocketMsgDesc, iov_count), 8);

    // StdioSlotDesc layout & constants
    assert_eq!(core::mem::size_of::<StdioSlotDesc>(), 8);
    assert_eq!(core::mem::align_of::<StdioSlotDesc>(), 4);
    assert_eq!(core::mem::offset_of!(StdioSlotDesc, cap_id), 0);
    assert_eq!(core::mem::offset_of!(StdioSlotDesc, kind), 4);
    assert_eq!(STDIO_KIND_CONSOLE, 0);
    assert_eq!(STDIO_KIND_FILE, 1);
    assert_eq!(STDIO_KIND_PIPE, 4);
    assert_eq!(STDIO_KIND_SOCKET, 7);
    assert_eq!(STDIO_KIND_DEVNULL, 8);
    assert_eq!(STDIO_KIND_PTY, 10);
    assert_eq!(STDIO_CAP_CLOSED, u32::MAX);

    // Core boot types & SysConfigQueryInfo
    assert_eq!(core::mem::size_of::<MemoryRegion>(), 24);
    assert_eq!(core::mem::align_of::<MemoryRegion>(), 8);
    assert_eq!(core::mem::size_of::<FramebufferInfo>(), 40);
    assert_eq!(core::mem::align_of::<FramebufferInfo>(), 8);
    assert_eq!(PERM_KIND_SYSCONFIG, 4);
    assert_eq!(PERM_KIND_CAMERA, 5);
    assert_eq!(PERM_KIND_AUDIO, 6);
    assert_eq!(PERM_KIND_LISTEN, 7);
    assert_eq!(PERM_OP_ALLOW, 1);
    assert_eq!(PERM_OP_REVOKE, 2);
    assert_eq!(PERM_OP_REMOVE_DENY, 3);
    assert_eq!(PERM_OP_DENY, 4);
    assert_eq!(core::mem::size_of::<PermGrantOpAbi>(), 80);
    assert_eq!(core::mem::align_of::<PermGrantOpAbi>(), 8);
    assert_eq!(core::mem::offset_of!(PermGrantOpAbi, arg0), 16);
    assert_eq!(core::mem::offset_of!(PermGrantOpAbi, app_id), 24);
    assert_eq!(core::mem::offset_of!(PermGrantOpAbi, spec), 48);
    assert_eq!(SYSCONFIG_APPLY_REBOOT_REQUIRED, 1);
    assert_eq!(SYSCONFIG_STATUS_REBOOT_REQUIRED, 1);
    assert_eq!(SYSCONFIG_STATUS_BOOT_LKG_FALLBACK, 2);
    assert_eq!(SYSCONFIG_STATUS_SIGNED_VERIFIED, 4);
    assert_eq!(SYSCONFIG_STATUS_HW_RO_MAPPED, 8);
    assert_eq!(core::mem::size_of::<SysConfigQueryInfo>(), 56);
    assert_eq!(core::mem::align_of::<SysConfigQueryInfo>(), 8);
    assert_eq!(core::mem::offset_of!(SysConfigQueryInfo, user_ro_va), 32);
    assert_eq!(core::mem::offset_of!(SysConfigQueryInfo, pending_generation), 48);
}
