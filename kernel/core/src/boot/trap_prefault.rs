use crate::state::{SYSCALL_STATE, UserFaultResolution, handle_user_fault_ex};
use kernel_hal::{Arch, PageTable as HalPageTable, PlatformDevices, VirtAddr as HalVirtAddr};
use runtime_abi::syscall::{
    MAX_SCM_RIGHTS, MAX_SPAWN_EXTRA_FDS, SocketMsgDesc, SpawnExDesc, SpawnExFdsDesc, SpawnFdMap,
    SyscallNr,
};

const USER_LIMIT: u64 = 0x0000_8000_0000_0000;
const MAX_UNIX_PREFAULT_BYTES: u64 = 524_288;
const MAX_STREAM_PREFAULT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SOCKET_IOVS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct PrefaultIoVec {
    base: u64,
    len: usize,
}

#[inline]
fn read_user_copy<A: Arch, T: Copy>(va: u64) -> Option<T> {
    let sz = core::mem::size_of::<T>();
    if sz == 0 || va < 4096 {
        return None;
    }
    let end = va.checked_add(sz as u64)?;
    if end > USER_LIMIT {
        return None;
    }
    let page_sz = (A::PAGE_SIZE as u64).max(4096);
    let pt = A::active_page_table();
    let start_page = va & !(page_sz - 1);
    let end_page = (end - 1) & !(page_sz - 1);
    if pt.translate(HalVirtAddr::new(start_page)).is_none()
        || (end_page != start_page && pt.translate(HalVirtAddr::new(end_page)).is_none())
    {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(va as *const T) })
}

#[inline]
pub(super) fn prefault_user_range<A: Arch, P: PlatformDevices>(
    va: u64,
    len: u64,
    is_write: bool,
) -> bool {
    let page_sz = (A::PAGE_SIZE as u64).max(4096);
    if va < 4096 || len == 0 || va >= USER_LIMIT {
        return true;
    }
    let capped_len = len.min(MAX_STREAM_PREFAULT_BYTES);
    let end = va.saturating_add(capped_len - 1).min(USER_LIMIT - 1);
    let start_page = va & !(page_sz - 1);
    let end_page = end & !(page_sz - 1);
    let mut page = start_page;
    loop {
        let needs_fault = A::active_page_table()
            .translate(HalVirtAddr::new(page))
            .is_none();
        if needs_fault {
            let res = handle_user_fault_ex::<A, P>(page, 0, is_write, false, false, false);
            if A::HHDM_OFFSET != 0 && !matches!(res, UserFaultResolution::DemandMapped) {
                return false;
            }
            if A::HHDM_OFFSET != 0
                && A::active_page_table()
                    .translate(HalVirtAddr::new(page))
                    .is_none()
            {
                let retry = handle_user_fault_ex::<A, P>(page, 0, is_write, false, false, false);
                if !matches!(retry, UserFaultResolution::DemandMapped)
                    || A::active_page_table()
                        .translate(HalVirtAddr::new(page))
                        .is_none()
                {
                    return false;
                }
            }
        }
        if page >= end_page {
            break;
        }
        page = page.saturating_add(page_sz);
    }
    true
}

#[inline]
fn prefault_sockaddr_out<A: Arch, P: PlatformDevices>(addr_ptr: u64, addrlen_ptr: u64) -> bool {
    if addrlen_ptr == 0 {
        return true;
    }
    if !prefault_user_range::<A, P>(addrlen_ptr, 4, true) {
        return false;
    }
    if addr_ptr == 0 {
        return true;
    }
    if let Some(len) = read_user_copy::<A, u32>(addrlen_ptr) {
        let clamped = (len as u64).min(256);
        if clamped > 0 {
            return prefault_user_range::<A, P>(addr_ptr, clamped, true);
        }
    }
    true
}

fn prefault_socket_msg<A: Arch, P: PlatformDevices>(msg_va: u64, is_recv: bool) -> bool {
    if msg_va < 4096 || msg_va >= USER_LIMIT {
        return true;
    }
    let desc_sz = core::mem::size_of::<SocketMsgDesc>() as u64;
    if !prefault_user_range::<A, P>(msg_va, desc_sz, false) {
        return false;
    }
    let Some(desc) = read_user_copy::<A, SocketMsgDesc>(msg_va) else {
        return true;
    };
    let rights_cnt = desc.rights_count.min(MAX_SCM_RIGHTS);
    if rights_cnt > 0 {
        let rights_bytes = (rights_cnt * core::mem::size_of::<u32>()) as u64;
        if !prefault_user_range::<A, P>(desc.rights_caps_ptr, rights_bytes, is_recv) {
            return false;
        }
    }
    let iov_cnt = desc.iov_count.min(MAX_SOCKET_IOVS);
    if iov_cnt > 0 {
        let iov_sz = core::mem::size_of::<PrefaultIoVec>() as u64;
        let iov_arr_bytes = (iov_cnt as u64).saturating_mul(iov_sz);
        if !prefault_user_range::<A, P>(desc.iov_ptr, iov_arr_bytes, false) {
            return false;
        }
        let max_buf = if is_recv {
            MAX_UNIX_PREFAULT_BYTES
        } else {
            MAX_STREAM_PREFAULT_BYTES
        };
        let mut remaining = max_buf;
        for i in 0..iov_cnt {
            if remaining == 0 {
                break;
            }
            let elem_va = desc.iov_ptr.saturating_add((i as u64).saturating_mul(iov_sz));
            let Some(iov) = read_user_copy::<A, PrefaultIoVec>(elem_va) else {
                break;
            };
            let take = (iov.len as u64).min(remaining);
            if take > 0 && !prefault_user_range::<A, P>(iov.base, take, is_recv) {
                return false;
            }
            remaining = remaining.saturating_sub(take);
        }
    }
    true
}

pub fn prefault_syscall_args<A: Arch, P: PlatformDevices>(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> bool {
    let Some(snr) = SyscallNr::from_u64(nr) else {
        return true;
    };
    match snr {
        SyscallNr::DebugWrite => prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::DebugRead | SyscallNr::ProcGetArgs => {
            prefault_user_range::<A, P>(a0, a1, true)
        }
        SyscallNr::TaskSpawn => {
            prefault_user_range::<A, P>(a0, a1, false)
                && prefault_user_range::<A, P>(a2, a3, false)
        }
        SyscallNr::TaskSpawnEx => {
            let desc_sz = core::mem::size_of::<SpawnExDesc>() as u64;
            if !prefault_user_range::<A, P>(a0, desc_sz, false) {
                return false;
            }
            if let Some(desc) = read_user_copy::<A, SpawnExDesc>(a0) {
                return prefault_user_range::<A, P>(desc.path_ptr, desc.path_len, false)
                    && prefault_user_range::<A, P>(desc.argv_ptr, desc.argv_len, false)
                    && prefault_user_range::<A, P>(desc.envp_ptr, desc.envp_len, false);
            }
            true
        }
        SyscallNr::TaskSpawnExFds => {
            let desc_sz = core::mem::size_of::<SpawnExFdsDesc>() as u64;
            if !prefault_user_range::<A, P>(a0, desc_sz, false) {
                return false;
            }
            if let Some(desc) = read_user_copy::<A, SpawnExFdsDesc>(a0) {
                let extra_bytes = desc
                    .extra_count
                    .min(MAX_SPAWN_EXTRA_FDS as u64)
                    .saturating_mul(core::mem::size_of::<SpawnFdMap>() as u64);
                return prefault_user_range::<A, P>(desc.base.path_ptr, desc.base.path_len, false)
                    && prefault_user_range::<A, P>(desc.base.argv_ptr, desc.base.argv_len, false)
                    && prefault_user_range::<A, P>(desc.base.envp_ptr, desc.base.envp_len, false)
                    && (extra_bytes == 0
                        || prefault_user_range::<A, P>(desc.extra_ptr, extra_bytes, false));
            }
            true
        }
        SyscallNr::TaskGetExtraFds => {
            a0 == 0 || a1 == 0 || prefault_user_range::<A, P>(a0, a1.min(4096), true)
        }
        SyscallNr::ChannelSend => {
            prefault_user_range::<A, P>(a1, a2, false)
                && prefault_user_range::<A, P>(a3, a4.saturating_mul(4), false)
        }
        SyscallNr::ChannelRecv => {
            prefault_user_range::<A, P>(a1, a2, true)
                && prefault_user_range::<A, P>(a3, a4.saturating_mul(4), true)
        }
        SyscallNr::ThreadCreate => {
            prefault_user_range::<A, P>(a1.saturating_sub(64), 64, true)
        }
        SyscallNr::ThreadJoin => prefault_user_range::<A, P>(a1, 8, true),
        SyscallNr::FutexWait | SyscallNr::FutexWaitTimeout | SyscallNr::FutexWake => {
            prefault_user_range::<A, P>(a0, 4, false)
        }
        SyscallNr::PipeCreate => prefault_user_range::<A, P>(a0, 8, true),
        SyscallNr::SocketPair => prefault_user_range::<A, P>(a3, 8, true),
        SyscallNr::EpollWait => prefault_user_range::<A, P>(a1, a2.saturating_mul(16), true),
        SyscallNr::EpollCtl => prefault_user_range::<A, P>(a3, 16, false),
        SyscallNr::SocketSendMsg => prefault_socket_msg::<A, P>(a1, false),
        SyscallNr::SocketRecvMsg => prefault_socket_msg::<A, P>(a1, true),
        SyscallNr::SocketBind => prefault_user_range::<A, P>(a1, a2, false),
        SyscallNr::SocketAccept => prefault_sockaddr_out::<A, P>(a1, a2),
        SyscallNr::SocketGetSockName => prefault_sockaddr_out::<A, P>(a2, a3),
        SyscallNr::SocketSetOpt => prefault_user_range::<A, P>(a3, a4, false),
        SyscallNr::FsOpen | SyscallNr::FsMkdir | SyscallNr::FsUnlink | SyscallNr::FsChdir
        | SyscallNr::FsSnapshot => prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::FsWrite => prefault_user_range::<A, P>(a1, a2, false),
        SyscallNr::FsRead => prefault_user_range::<A, P>(a1, a2, true),
        SyscallNr::FsIoctl => prefault_user_range::<A, P>(a2, 64, true),
        SyscallNr::FsSendFile => a2 == 0 || prefault_user_range::<A, P>(a2, 8, true),
        SyscallNr::FsStat => {
            (a1 == 0 || prefault_user_range::<A, P>(a0, a1, false))
                && prefault_user_range::<A, P>(a2, 16, true)
                && (a3 == 0 || prefault_user_range::<A, P>(a3, 4, true))
        }
        SyscallNr::FsChmod => a1 == 0 || prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::MemfdCreate => a0 == 0 || prefault_user_range::<A, P>(a0, 1, false),
        SyscallNr::FsList => {
            prefault_user_range::<A, P>(a0, a1, false)
                && prefault_user_range::<A, P>(a2, a3, true)
        }
        SyscallNr::FsRename | SyscallNr::FsClone => {
            prefault_user_range::<A, P>(a0, a1, false)
                && prefault_user_range::<A, P>(a2, a3, false)
        }
        SyscallNr::FsGetCwd => prefault_user_range::<A, P>(a0, a1, true),
        SyscallNr::DevList => prefault_user_range::<A, P>(a0, a1.min(64).saturating_mul(128), true),
        SyscallNr::DevLookup => prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::NetInfo | SyscallNr::NetDhcp => prefault_user_range::<A, P>(a0, 32, true),
        SyscallNr::VppStats => prefault_user_range::<A, P>(a0, 32, true),
        SyscallNr::DmaFileToGpu => {
            prefault_user_range::<A, P>(a0, a1, false) && prefault_user_range::<A, P>(a2, 32, true)
        }
        SyscallNr::NetConnect => {
            let is_unix = {
                let st = SYSCALL_STATE.lock();
                st.caps
                    .get(
                        runtime_abi::syscall::CapId(a0 as u32),
                        runtime_abi::syscall::CapRights::WRITE,
                    )
                    .is_some_and(|e| matches!(e.object, crate::cap::CapObject::UnixSocket { .. }))
            };
            !is_unix || prefault_user_range::<A, P>(a1, a2, false)
        }
        SyscallNr::NetSend => {
            prefault_user_range::<A, P>(a1, a2.min(crate::net_runtime::zc_net_io_chunk_limit()), false)
        }
        SyscallNr::NetRecv => {
            prefault_user_range::<A, P>(a1, a2.min(crate::net_runtime::zc_net_io_chunk_limit()), true)
        }
        SyscallNr::NetDnsLookup => prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::GfxInfo | SyscallNr::InputPoll | SyscallNr::AccelQuery => {
            prefault_user_range::<A, P>(a0, 64, true)
        }
        SyscallNr::GfxSubmit => prefault_user_range::<A, P>(a0, a1.saturating_mul(64), false),
        SyscallNr::GfxDrawText => prefault_user_range::<A, P>(a3, a4.min(256), false),
        SyscallNr::GfxBlitLayer => prefault_user_range::<A, P>(a0, 64, false),
        SyscallNr::NetTcpExchange => {
            prefault_user_range::<A, P>(a2, a3, false) && prefault_user_range::<A, P>(a4, a5, true)
        }
        SyscallNr::SecStatus => prefault_user_range::<A, P>(a0, 80, true),
        SyscallNr::SecUnlockUser => prefault_user_range::<A, P>(a1, a2, false),
        SyscallNr::SecAttest => {
            prefault_user_range::<A, P>(a0, 16, false)
                && prefault_user_range::<A, P>(a1, 80, true)
        }
        SyscallNr::PermRequest | SyscallNr::PermCheck => {
            prefault_user_range::<A, P>(a0, a1, false)
                && (a2 != 3 || prefault_user_range::<A, P>(a3, a4, false))
        }
        SyscallNr::PermRevokeApp => prefault_user_range::<A, P>(a0, a1, false),
        SyscallNr::PermPollPending => prefault_user_range::<A, P>(a0, 128, true),
        SyscallNr::PermManage => prefault_user_range::<A, P>(
            a0,
            core::mem::size_of::<runtime_abi::syscall::PermGrantOpAbi>() as u64,
            false,
        ),
        SyscallNr::PermListGrants => prefault_user_range::<A, P>(a0, a1, true),
        SyscallNr::GetRandom => prefault_user_range::<A, P>(a0, a1, true),
        SyscallNr::GetPidTid => prefault_user_range::<A, P>(a0, 16, true),
        SyscallNr::PowerGetState => prefault_user_range::<A, P>(
            a0,
            core::mem::size_of::<runtime_abi::syscall::PowerStateAbi>() as u64,
            true,
        ),
        _ => true,
    }
}
