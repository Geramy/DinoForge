//! Top-level syscall router delegating to focused domain handlers.

pub(crate) mod accel;
pub(crate) mod fs;
pub(crate) mod proc_mm;
pub(crate) mod sec_perm;

use crate::{compositor, net_runtime};
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::syscall::{Errno, SyscallNr};

pub extern "C" fn syscall_dispatch<A: Arch, P: PlatformDevices>(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    match nr {
        // --- Console, Tasks, Futex, VMO, DMA, IPC Channels, Fences, Core Leases ---
        x if x == SyscallNr::DebugWrite as u64 => proc_mm::handle_debug_write::<P>(a0, a1),
        x if x == SyscallNr::DebugRead as u64 => proc_mm::handle_debug_read::<A, P>(a0, a1, a2),
        x if x == SyscallNr::TaskExit as u64 => proc_mm::handle_task_exit::<A>(a0),
        x if x == SyscallNr::TaskYield as u64 => proc_mm::handle_task_yield::<A>(),
        x if x == SyscallNr::SleepNs as u64 => proc_mm::handle_sleep_ns::<A>(a0),
        x if x == SyscallNr::TaskSpawn as u64 => proc_mm::handle_task_spawn::<A, P>(a0, a1, a2, a3),
        x if x == SyscallNr::TaskWait as u64 => proc_mm::handle_task_wait(a0),
        x if x == SyscallNr::ThreadCreate as u64 => {
            proc_mm::handle_thread_create::<A>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::ThreadJoin as u64 => proc_mm::handle_thread_join(a0),
        x if x == SyscallNr::TaskSpawnEx as u64 => proc_mm::handle_task_spawn_ex::<A, P>(a0),
        x if x == SyscallNr::FaultHandlerRegister as u64 => {
            proc_mm::handle_fault_handler_register(a0, a1, a2)
        }
        x if x == SyscallNr::ProcSetTls as u64 => proc_mm::handle_proc_set_tls::<A>(a0),
        x if x == SyscallNr::ProcGetTls as u64 => proc_mm::handle_proc_get_tls::<A>(),
        x if x == SyscallNr::FutexWait as u64 => proc_mm::handle_futex_wait::<A>(a0, a1),
        x if x == SyscallNr::FutexWake as u64 => proc_mm::handle_futex_wake(a0, a1),
        x if x == SyscallNr::ProcGetArgs as u64 => proc_mm::handle_proc_get_args(a0, a1),
        x if x == SyscallNr::ClockNowNs as u64 => proc_mm::handle_clock_now_ns::<A>(),
        x if x == SyscallNr::VmoCreate as u64 => proc_mm::handle_vmo_create::<A>(a0),
        x if x == SyscallNr::VmoMap as u64 => proc_mm::handle_vmo_map::<A>(a0),
        x if x == SyscallNr::VmoUnmap as u64 => proc_mm::handle_vmo_unmap::<A>(a0, a1),
        x if x == SyscallNr::VmoMapFile as u64 => {
            proc_mm::handle_vmo_map_file::<A, P>(a0, a1, a2, a3, a4)
        }
        x if x == SyscallNr::VmoPinDma as u64 => proc_mm::handle_vmo_pin_dma(a0, a1),
        x if x == SyscallNr::DevList as u64 => proc_mm::handle_dev_list::<P>(a0, a1),
        x if x == SyscallNr::DevLookup as u64 => proc_mm::handle_dev_lookup::<P>(a0, a1),
        x if x == SyscallNr::DmaMap as u64 => proc_mm::handle_dma_map::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::DmaRemap as u64 => proc_mm::handle_dma_remap::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::DmaUnmap as u64 => proc_mm::handle_dma_unmap(a0),
        x if x == SyscallNr::ChannelCreate as u64 => proc_mm::handle_channel_create(a0),
        x if x == SyscallNr::ChannelSend as u64 => proc_mm::handle_channel_send(a0, a1, a2, a3, a4),
        x if x == SyscallNr::ChannelRecv as u64 => {
            proc_mm::handle_channel_recv(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::FenceCreate as u64 => proc_mm::handle_fence_create(a0),
        x if x == SyscallNr::FenceSignal as u64 => proc_mm::handle_fence_signal(a0, a1),
        x if x == SyscallNr::FenceWait as u64 => proc_mm::handle_fence_wait(a0, a1),
        x if x == SyscallNr::PipeCreate as u64 => fs::handle_pipe_create(a0),
        x if x == SyscallNr::CoreLeaseAcquire as u64 => proc_mm::handle_core_lease_acquire(a0),
        x if x == SyscallNr::CoreLeaseRelease as u64 => proc_mm::handle_core_lease_release(a0),

        // --- DinoFS File Syscalls ---
        x if x == SyscallNr::FsOpen as u64 => fs::handle_fs_open::<P>(a0, a1, a2),
        x if x == SyscallNr::FsWrite as u64 => fs::handle_fs_write::<P>(a0, a1, a2),
        x if x == SyscallNr::FsRead as u64 => fs::handle_fs_read::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::FsClose as u64 => fs::handle_fs_close(a0),
        x if x == SyscallNr::FsStat as u64 => fs::handle_fs_stat(a0, a1, a2),
        x if x == SyscallNr::FsList as u64 => fs::handle_fs_list(a0, a1, a2, a3),
        x if x == SyscallNr::FsMkdir as u64 => fs::handle_fs_mkdir::<P>(a0, a1),
        x if x == SyscallNr::FsUnlink as u64 => fs::handle_fs_unlink::<P>(a0, a1),
        x if x == SyscallNr::FsRename as u64 => fs::handle_fs_rename::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::FsClone as u64 => fs::handle_fs_clone::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::FsSnapshot as u64 => fs::handle_fs_snapshot::<P>(a0, a1),
        x if x == SyscallNr::FsSeek as u64 => fs::handle_fs_seek(a0, a1, a2),
        x if x == SyscallNr::FsTruncate as u64 => fs::handle_fs_truncate::<P>(a0, a1),
        x if x == SyscallNr::FsGetCwd as u64 => fs::handle_fs_get_cwd(a0, a1),
        x if x == SyscallNr::FsChdir as u64 => fs::handle_fs_chdir(a0, a1),

        // --- Accelerator / Loom & File -> GPU DMA Syscalls ---
        x if x == SyscallNr::AccelQuery as u64 => accel::handle_accel_query(a0),
        x if x == SyscallNr::AccelCreateQueue as u64 => accel::handle_accel_create_queue(),
        x if x == SyscallNr::AccelMapVmo as u64 => accel::handle_accel_map_vmo(a0, a1),
        x if x == SyscallNr::AccelSubmit as u64 => accel::handle_accel_submit(a0, a1, a2),
        x if x == SyscallNr::DmaFileToGpu as u64 => {
            accel::handle_dma_file_to_gpu::<A, P>(a0, a1, a2)
        }

        // --- Networking, VPP & Persistent Capability Sockets ---
        x if x == SyscallNr::NetInfo as u64 => net_runtime::handle_net_info(a0),
        x if x == SyscallNr::NetDhcp as u64 => net_runtime::handle_net_dhcp::<A, P>(a0),
        x if x == SyscallNr::NetPing as u64 => net_runtime::handle_net_ping::<A, P>(a0, a1),
        x if x == SyscallNr::VppStats as u64 => net_runtime::handle_vpp_stats(a0),
        x if x == SyscallNr::NetTcpExchange as u64 => {
            net_runtime::handle_net_tcp_exchange::<A, P>(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::NetSocket as u64 => net_runtime::handle_net_socket::<A, P>(a0),
        x if x == SyscallNr::NetConnect as u64 => {
            net_runtime::handle_net_connect::<A, P>(a0, a1, a2)
        }
        x if x == SyscallNr::NetSend as u64 => net_runtime::handle_net_send::<A, P>(a0, a1, a2),
        x if x == SyscallNr::NetRecv as u64 => net_runtime::handle_net_recv::<A, P>(a0, a1, a2),
        x if x == SyscallNr::NetClose as u64 => net_runtime::handle_net_close::<A, P>(a0),
        x if x == SyscallNr::NetDnsLookup as u64 => {
            net_runtime::handle_net_dns_lookup::<A, P>(a0, a1)
        }

        // --- Abstract Loom Graphics Syscalls ---
        x if x == SyscallNr::GfxBlitLayer as u64 => compositor::handle_gfx_blit_layer::<A>(a0),
        x if x == SyscallNr::GfxInfo as u64 => compositor::handle_gfx_info(a0),
        x if x == SyscallNr::GfxSubmit as u64 => compositor::handle_gfx_submit::<A>(a0, a1, a2),
        x if x == SyscallNr::GfxDrawText as u64 => {
            compositor::handle_gfx_draw_text(a0, a1, a2, a3, a4, a5)
        }

        // --- Input, Hardware Security & Consent Permissions ---
        x if x == SyscallNr::InputPoll as u64 => sec_perm::handle_input_poll(a0),
        x if x == SyscallNr::SecStatus as u64 => sec_perm::handle_sec_status(a0),
        x if x == SyscallNr::SecUnlockUser as u64 => sec_perm::handle_sec_unlock_user(a0, a1, a2),
        x if x == SyscallNr::SecLockVault as u64 => sec_perm::handle_sec_lock_vault(a0),
        x if x == SyscallNr::SecAttest as u64 => sec_perm::handle_sec_attest(a0, a1),
        x if x == SyscallNr::PermRequest as u64 => {
            sec_perm::handle_perm_request::<P>(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::PermCheck as u64 => {
            sec_perm::handle_perm_check::<P>(a0, a1, a2, a3, a4)
        }
        x if x == SyscallNr::PermRevokeApp as u64 => sec_perm::handle_perm_revoke_app::<P>(a0, a1),
        x if x == SyscallNr::PermPollPending as u64 => sec_perm::handle_perm_poll_pending(a0),
        x if x == SyscallNr::PermDecide as u64 => sec_perm::handle_perm_decide::<P>(a0, a1),

        _ => Errno::NoSys as isize,
    }
}
