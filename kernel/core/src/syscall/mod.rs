//! Top-level syscall router delegating to focused domain handlers.

pub mod accel;
pub mod fs;
pub mod ipc;
pub(crate) mod mm;
pub mod power;
pub(crate) mod proc;
pub mod pty;
pub mod sec_perm;
pub mod sysconfig;
pub(crate) mod thread;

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
        // --- Console, Process Lifecycle, Clock, Fault Trampoline & Core Leases ---
        x if x == SyscallNr::DebugWrite as u64 => proc::handle_debug_write::<A, P>(a0, a1),
        x if x == SyscallNr::DebugRead as u64 => proc::handle_debug_read::<A, P>(a0, a1, a2),
        x if x == SyscallNr::TaskExit as u64 => proc::handle_task_exit::<A>(a0),
        x if x == SyscallNr::TaskSpawn as u64 => proc::handle_task_spawn::<A, P>(a0, a1, a2, a3),
        x if x == SyscallNr::TaskWait as u64 => proc::handle_task_wait(a0, a1),
        x if x == SyscallNr::TaskSpawnEx as u64 => proc::handle_task_spawn_ex::<A, P>(a0),
        x if x == SyscallNr::TaskSpawnExFds as u64 => {
            proc::handle_task_spawn_ex_fds::<A, P>(a0)
        }
        x if x == SyscallNr::TaskGetStdio as u64 => proc::handle_task_get_stdio(a0, a1),
        x if x == SyscallNr::TaskGetExtraFds as u64 => proc::handle_task_get_extra_fds(a0, a1),
        x if x == SyscallNr::FaultHandlerRegister as u64 => {
            proc::handle_fault_handler_register(a0, a1, a2)
        }
        x if x == SyscallNr::ProcGetArgs as u64 => proc::handle_proc_get_args::<A>(a0, a1),
        x if x == SyscallNr::ClockNowNs as u64 => proc::handle_clock_now_ns::<A>(),
        x if x == SyscallNr::CoreLeaseAcquire as u64 => proc::handle_core_lease_acquire(a0),
        x if x == SyscallNr::CoreLeaseRelease as u64 => proc::handle_core_lease_release(a0),

        // --- Thread Scheduling, Sleep, TLS & Futex ---
        x if x == SyscallNr::TaskYield as u64 => thread::handle_task_yield::<A>(),
        x if x == SyscallNr::PreemptCtlMap as u64 => proc::handle_preempt_ctl_map::<A>(a0),
        x if x == SyscallNr::YieldSafePoint as u64 => proc::handle_yield_safe_point::<A>(a0, a1),
        x if x == SyscallNr::SleepNs as u64 => thread::handle_sleep_ns::<A>(a0),
        x if x == SyscallNr::ThreadCreate as u64 => {
            thread::handle_thread_create::<A>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::ThreadJoin as u64 => thread::handle_thread_join::<A>(a0),
        x if x == SyscallNr::ProcSetTls as u64 => thread::handle_proc_set_tls::<A>(a0),
        x if x == SyscallNr::ProcGetTls as u64 => thread::handle_proc_get_tls::<A>(),
        x if x == SyscallNr::FutexWait as u64 => thread::handle_futex_wait::<A>(a0, a1),
        x if x == SyscallNr::FutexWake as u64 => thread::handle_futex_wake::<A>(a0, a1),
        x if x == SyscallNr::FutexWaitTimeout as u64 => {
            thread::handle_futex_wait_timeout::<A>(a0, a1, a2)
        }

        // --- VMO, File Mapping, Device Lookup & DMA ---
        x if x == SyscallNr::VmoCreate as u64 => mm::handle_vmo_create::<A>(a0),
        x if x == SyscallNr::VmoMap as u64 => mm::handle_vmo_map::<A>(a0),
        x if x == SyscallNr::VmoUnmap as u64 => mm::handle_vmo_unmap::<A>(a0, a1),
        x if x == SyscallNr::VmoMapFile as u64 => {
            mm::handle_vmo_map_file::<A, P>(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::VmoPinDma as u64 => mm::handle_vmo_pin_dma(a0, a1),
        x if x == SyscallNr::DevList as u64 => mm::handle_dev_list::<P>(a0, a1),
        x if x == SyscallNr::DevLookup as u64 => mm::handle_dev_lookup::<P>(a0, a1),
        x if x == SyscallNr::DmaMap as u64 => mm::handle_dma_map::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::DmaRemap as u64 => mm::handle_dma_remap::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::DmaUnmap as u64 => mm::handle_dma_unmap(a0),
        x if x == SyscallNr::VmoProtect as u64 => mm::handle_vmo_protect::<A>(a0, a1, a2, a3),
        x if x == SyscallNr::MmapAnon as u64 => {
            mm::handle_mmap_anon::<A>(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::VmoMadvise as u64 => mm::handle_vmo_madvise::<A>(a0, a1, a2),
        x if x == SyscallNr::MemfdCreate as u64 => mm::handle_memfd_create::<A>(a0, a1),

        // --- IPC Channels, Fences, Pipes, Epoll, EventFd & AF_UNIX Sockets ---
        x if x == SyscallNr::ChannelCreate as u64 => ipc::handle_channel_create(a0),
        x if x == SyscallNr::ChannelSend as u64 => ipc::handle_channel_send(a0, a1, a2, a3, a4),
        x if x == SyscallNr::ChannelRecv as u64 => ipc::handle_channel_recv(a0, a1, a2, a3, a4, a5),
        x if x == SyscallNr::FenceCreate as u64 => ipc::handle_fence_create(a0),
        x if x == SyscallNr::FenceSignal as u64 => ipc::handle_fence_signal(a0, a1),
        x if x == SyscallNr::FenceWait as u64 => ipc::handle_fence_wait(a0, a1),
        x if x == SyscallNr::PipeCreate as u64 => fs::handle_pipe_create(a0),
        x if x == SyscallNr::EpollCreate as u64 => ipc::handle_epoll_create(a0),
        x if x == SyscallNr::EpollCtl as u64 => ipc::handle_epoll_ctl(a0, a1, a2, a3),
        x if x == SyscallNr::EpollWait as u64 => ipc::handle_epoll_wait::<A>(a0, a1, a2, a3),
        x if x == SyscallNr::EventFd as u64 => ipc::handle_eventfd(a0, a1),
        x if x == SyscallNr::SocketPair as u64 => ipc::handle_socketpair(a0, a1, a2, a3),
        x if x == SyscallNr::SocketSendMsg as u64 => ipc::handle_socket_sendmsg(a0, a1, a2),
        x if x == SyscallNr::SocketRecvMsg as u64 => ipc::handle_socket_recvmsg::<A>(a0, a1, a2),
        x if x == SyscallNr::SocketBind as u64 => ipc::handle_socket_bind::<P>(a0, a1, a2),
        x if x == SyscallNr::SocketListen as u64 => ipc::handle_socket_listen::<P>(a0, a1),
        x if x == SyscallNr::SocketAccept as u64 => {
            ipc::handle_socket_accept::<A, P>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::SocketSetOpt as u64 => {
            ipc::handle_socket_setopt(a0, a1, a2, a3, a4)
        }
        x if x == SyscallNr::SocketGetSockName as u64 => {
            ipc::handle_socket_getsockname(a0, a1, a2, a3)
        }

        // --- DinoFS File Syscalls ---
        x if x == SyscallNr::FsOpen as u64 => fs::handle_fs_open::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::FsWrite as u64 => fs::handle_fs_write::<A, P>(a0, a1, a2),
        x if x == SyscallNr::FsRead as u64 => fs::handle_fs_read::<P>(a0, a1, a2, a3),
        x if x == SyscallNr::FsClose as u64 => fs::handle_fs_close::<P>(a0),
        x if x == SyscallNr::FsStat as u64 => fs::handle_fs_stat(a0, a1, a2, a3),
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
        x if x == SyscallNr::FsFlock as u64 => fs::handle_fs_flock(a0, a1),
        x if x == SyscallNr::FsLink as u64 => fs::handle_fs_link::<P>(a0, a1, a2, a3),

        // --- Accelerator / Loom & File -> GPU DMA Syscalls ---
        x if x == SyscallNr::AccelQuery as u64 => accel::handle_accel_query::<P>(a0),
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
        x if x == SyscallNr::NetSocket as u64 => {
            net_runtime::handle_net_socket::<A, P>(a0, a1, a2)
        }
        x if x == SyscallNr::NetConnect as u64 => {
            net_runtime::handle_net_connect::<A, P>(a0, a1, a2)
        }
        x if x == SyscallNr::NetSend as u64 => {
            net_runtime::handle_net_send::<A, P>(a0, a1, a2, a3, a4, a5)
        }
        x if x == SyscallNr::NetRecv as u64 => {
            net_runtime::handle_net_recv::<A, P>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::NetClose as u64 => net_runtime::handle_net_close::<A, P>(a0),
        x if x == SyscallNr::NetDnsLookup as u64 => {
            net_runtime::handle_net_dns_lookup::<A, P>(a0, a1)
        }

        // --- Abstract Loom Graphics Syscalls ---
        x if x == SyscallNr::GfxCreateLayer as u64 => {
            ipc::handle_gfx_create_layer::<A>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::GfxDestroyLayer as u64 => ipc::handle_gfx_destroy_layer(a0),
        x if x == SyscallNr::GfxBlitLayer as u64 => compositor::handle_gfx_blit_layer::<A>(a0),
        x if x == SyscallNr::GfxSetLayerProps as u64 => {
            ipc::handle_gfx_set_layer_props(a0, a1, a2, a3)
        }
        x if x == SyscallNr::GfxInfo as u64 => compositor::handle_gfx_info(a0),
        x if x == SyscallNr::GfxSubmit as u64 => compositor::handle_gfx_submit::<A>(a0, a1, a2),
        x if x == SyscallNr::GfxDrawText as u64 => {
            compositor::handle_gfx_draw_text(a0, a1, a2, a3, a4, a5)
        }

        // --- Input, Hardware Security, Entropy, Identity & Consent Permissions ---
        x if x == SyscallNr::InputPoll as u64 => sec_perm::handle_input_poll::<A, P>(a0),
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
        x if x == SyscallNr::PermManage as u64 => sec_perm::handle_perm_manage::<P>(a0, a1),
        x if x == SyscallNr::PermListGrants as u64 => {
            sec_perm::handle_perm_list_grants::<P>(a0, a1)
        }
        x if x == SyscallNr::GetRandom as u64 => sec_perm::handle_get_random::<A>(a0, a1, a2),
        x if x == SyscallNr::GetPidTid as u64 => proc::handle_get_pid_tid::<A>(a0),
        x if x == SyscallNr::KillSignal as u64 => proc::handle_kill_signal::<A>(a0, a1, a2),

        // --- Live SysConfig Apply (consent-gated) & Read-Only Query ---
        x if x == SyscallNr::SysConfigApply as u64 => {
            sysconfig::handle_sysconfig_apply::<A, P>(a0, a1, a2, a3)
        }
        x if x == SyscallNr::SysConfigQuery as u64 => sysconfig::handle_sysconfig_query::<A>(a0, a1),
        x if x == SyscallNr::FsIoctl as u64 => fs::handle_fs_ioctl::<A>(a0, a1, a2),
        x if x == SyscallNr::FsChmod as u64 => fs::handle_fs_chmod::<P>(a0, a1, a2),
        x if x == SyscallNr::FsFcntl as u64 => fs::handle_fs_fcntl(a0, a1, a2),
        x if x == SyscallNr::FsSendFile as u64 => fs::handle_fs_sendfile::<A, P>(a0, a1, a2, a3),

        // --- Multi-Domain DVFS & System Power Mode Syscalls ---
        x if x == SyscallNr::PowerSetMode as u64 => power::handle_power_set_mode::<A, P>(a0),
        x if x == SyscallNr::PowerGetState as u64 => power::handle_power_get_state::<A>(a0),
        x if x == SyscallNr::DvfsVote as u64 => power::handle_dvfs_vote::<A>(a0, a1, a2),

        _ => Errno::NoSys as isize,
    }
}
