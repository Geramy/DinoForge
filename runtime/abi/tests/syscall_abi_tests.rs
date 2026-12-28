//! ABI layout & syscall number stability tests for `runtime-abi`.

use runtime_abi::syscall::{
    Errno, PROT_R, PROT_W, PROT_X, SEEK_CUR, SEEK_END, SEEK_SET, SpawnExDesc, SyscallNr,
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
