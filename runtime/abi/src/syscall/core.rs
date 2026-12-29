/// Unforgeable per-process capability handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapId(pub u32);

/// Capability permission bitmask.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapRights(pub u32);

impl CapRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const MAP: Self = Self(1 << 2);
    pub const DMA: Self = Self(1 << 3);
    pub const SUBMIT: Self = Self(1 << 4);
    pub const PIN_CORE: Self = Self(1 << 5);
    pub const DUPLICATE: Self = Self(1 << 6);
    pub const TRANSFER: Self = Self(1 << 7);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Core reservation options for exclusive `CoreLease` pinning.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreLeaseRequest {
    pub core_id: u32,
    pub core_class: u32,
    pub exclusive_nohz: u32,
    pub _reserved: u32,
}

/// Open flags for `SyscallNr::FsOpen`.
pub const FS_OPEN_READ: u64 = 1 << 0;
pub const FS_OPEN_WRITE: u64 = 1 << 1;
pub const FS_OPEN_CREATE: u64 = 1 << 2;
pub const FS_OPEN_TRUNC: u64 = 1 << 3;
pub const FS_OPEN_EXCL: u64 = 1 << 4;
pub const FS_MODE_VALID: u64 = 0x1_0000;

/// Seek origin constants for `SyscallNr::FsSeek`.
pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;

/// Memory protection flags for `VmoMapFile`, `VmoProtect`, `MmapAnon`, and demand-paged VMAs.
pub const PROT_NONE: u32 = 0;
pub const PROT_R: u32 = 1 << 0;
pub const PROT_W: u32 = 1 << 1;
pub const PROT_X: u32 = 1 << 2;

/// Memory mapping flags for `MmapAnon` and `VmoMapFile`.
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
pub const MAP_ANON: u32 = MAP_ANONYMOUS;

/// Memory advice flags for `SyscallNr::VmoMadvise` (`139`).
pub const MADV_NORMAL: u32 = 0;
pub const MADV_DONTNEED: u32 = 4;
pub const MADV_FREE: u32 = 8;

/// `SyscallNr::MemfdCreate` (`140`) flags and `FsFcntl` (`141`) sealing/read-only dup commands.
pub const MFD_CLOEXEC: u32 = 1;
pub const MFD_ALLOW_SEALING: u32 = 2;
pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
pub const F_ADD_SEALS: u32 = 1033;
pub const F_GET_SEALS: u32 = 1034;
pub const DF_F_DUPFD_CLOEXEC_RO: u32 = 0x4446_524F;

/// Epoll event flags and control operations (`EpollCreate`, `EpollCtl`, `EpollWait`).
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLPRI: u32 = 0x002;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLLET: u32 = 1u32 << 31;

pub const EPOLL_CTL_ADD: u32 = 1;
pub const EPOLL_CTL_DEL: u32 = 2;
pub const EPOLL_CTL_MOD: u32 = 3;
pub const EPOLL_CLOEXEC: u32 = 0x80000;

/// Uniform 16-byte epoll event structure shared across all architectures.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpollEvent {
    pub events: u32,
    pub _pad: u32,
    pub data: u64,
}

impl EpollEvent {
    pub const fn empty() -> Self {
        Self {
            events: 0,
            _pad: 0,
            data: 0,
        }
    }
}

/// Flags for `SyscallNr::EventFd`.
pub const EFD_SEMAPHORE: u32 = 1;
pub const EFD_NONBLOCK: u32 = 0x800;
pub const EFD_CLOEXEC: u32 = 0x80000;

/// Socket address family, socket type, and `SCM_RIGHTS` constants (`114..=120`, `124`).
pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_SEQPACKET: u32 = 5;
pub const SOCK_NONBLOCK: u32 = 0x800;
pub const SOCK_CLOEXEC: u32 = 0x80000;
pub const SOL_SOCKET: u32 = 1;
pub const SCM_RIGHTS: u32 = 1;
pub const MAX_SCM_RIGHTS: usize = 16;
pub const MSG_PEEK: u32 = 0x2;
pub const MSG_DONTWAIT: u32 = 0x40;

/// Message descriptor for `SyscallNr::SocketSendMsg` (`115`) and `SocketRecvMsg` (`116`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketMsgDesc {
    pub iov_ptr: u64,
    pub iov_count: usize,
    pub rights_caps_ptr: u64,
    pub rights_count: usize,
    pub flags: u32,
    pub _pad: u32,
}

impl SocketMsgDesc {
    pub const fn empty() -> Self {
        Self {
            iov_ptr: 0,
            iov_count: 0,
            rights_caps_ptr: 0,
            rights_count: 0,
            flags: 0,
            _pad: 0,
        }
    }
}

/// Stdio slot kind discriminants returned by `SyscallNr::TaskGetStdio` (`47`).
pub const STDIO_KIND_CONSOLE: u32 = 0;
pub const STDIO_KIND_FILE: u32 = 1;
pub const STDIO_KIND_PIPE: u32 = 4;
pub const STDIO_KIND_SOCKET: u32 = 7;
pub const STDIO_KIND_DEVNULL: u32 = 8;
pub const STDIO_KIND_PTY: u32 = 10;

/// Sentinel handle passed in `SpawnExDesc` when fd 0/1/2 is closed.
pub const STDIO_CAP_CLOSED: u32 = u32::MAX;

/// Maximum extra inherited FDs (`fd >= 3`) permitted in [`SpawnExFdsDesc`].
pub const MAX_SPAWN_EXTRA_FDS: usize = 64;

/// Per-slot inherited/redirected stdio descriptor returned by `SyscallNr::TaskGetStdio` (`47`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdioSlotDesc {
    pub cap_id: u32,
    pub kind: u32,
}

impl StdioSlotDesc {
    pub const fn empty() -> Self {
        Self { cap_id: 0, kind: 0 }
    }
}

/// Parent-to-child extra FD (`child_fd >= 3`) mapping passed to `SyscallNr::TaskSpawnExFds` (`137`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnFdMap {
    pub child_fd: u32,
    pub cap_id: u32,
}

/// Extended process spawn descriptor for `SyscallNr::TaskSpawnEx`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnExDesc {
    pub path_ptr: u64,
    pub path_len: u64,
    pub argv_ptr: u64,
    pub argv_len: u64,
    pub envp_ptr: u64,
    pub envp_len: u64,
    pub stdin_h: u32,
    pub stdout_h: u32,
    pub stderr_h: u32,
}

/// Extended process spawn descriptor with extra FDs (`>= 3`) for `SyscallNr::TaskSpawnExFds` (`137`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnExFdsDesc {
    pub base: SpawnExDesc,
    pub extra_ptr: u64,
    pub extra_count: u64,
}

/// Inherited extra FD entry returned to a spawned child by `SyscallNr::TaskGetExtraFds` (`138`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildExtraFdDesc {
    pub child_fd: u32,
    pub cap_id: u32,
    pub kind: u32,
    pub _pad: u32,
}

/// File metadata returned by `SyscallNr::FsStat`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub size_bytes: u64,
    pub crc32c: u32,
    pub kind: u32,
}
