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
    /// Preferred physical core index, or `u32::MAX` to allocate by class.
    pub core_id: u32,
    /// 0 = any user core, 1 = performance (P-core), 2 = efficiency (E-core).
    pub core_class: u32,
    /// Non-zero to prevent SMT sibling sharing and enable tickless mode.
    pub exclusive_nohz: u32,
    pub _reserved: u32,
}

/// Open flags for `SyscallNr::FsOpen`.
pub const FS_OPEN_READ: u64 = 1 << 0;
pub const FS_OPEN_WRITE: u64 = 1 << 1;
pub const FS_OPEN_CREATE: u64 = 1 << 2;
pub const FS_OPEN_TRUNC: u64 = 1 << 3;

/// Seek origin constants for `SyscallNr::FsSeek`.
pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;

/// Memory protection flags for `SyscallNr::VmoMapFile` and demand-paged VMAs.
pub const PROT_R: u32 = 1 << 0;
pub const PROT_W: u32 = 1 << 1;
pub const PROT_X: u32 = 1 << 2;

/// Extended process spawn descriptor for `SyscallNr::TaskSpawnEx`.
///
/// Wires structured argv, envp, and redirected/inherited stdio capability handles
/// directly into the new child process without POSIX `fork()` overhead.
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

/// File metadata returned by `SyscallNr::FsStat`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub size_bytes: u64,
    pub crc32c: u32,
    pub kind: u32, // 1 = file, 2 = dir
}

/// Accelerator descriptor returned by `SyscallNr::AccelQuery`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelDesc {
    pub compute_units: u32,
    pub max_queues: u16,
    pub unified_memory: u8,
    pub rebar_supported: u8,
    pub vram_bytes: u64,
    pub isa_name: [u8; 32],
}

/// Network interface + WiFi status returned by `SyscallNr::NetInfo` / `NetDhcp`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetStatus {
    pub mac: [u8; 6],
    pub link_up: u8,
    pub wifi_connected: u8,
    pub speed_mbps: u32,
    pub ipv4: [u8; 4],
    pub gateway: [u8; 4],
    pub offloads: u32,
}

/// VPP + Protocol Studio packet counters returned by `SyscallNr::VppStats`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VppStatsAbi {
    pub total_packets: u32,
    pub routed_pool: u32,
    pub dropped_l7: u32,
    pub rate_limited: u32,
    pub short_messages: u32,
    pub rewritten_fields: u32,
}

/// 1:1 Hardware Device Identifier matching `machine.toml` / `/etc/devices.toml` and generated
/// C++/Rust `devices::*` constants.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId(pub u32);

impl DeviceId {
    pub const INVALID: Self = Self(0);
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Unknown = 0,
    Storage = 1,
    Network = 2,
    Gpu = 3,
    Npu = 4,
    Display = 5,
    Serial = 6,
    Usb = 7,
    Input = 8,
    Audio = 9,
    Power = 10,
    Camera = 11,
}

/// 1:1 Device Registry Entry shared between `machine.toml`, kernel, Rust, and C++23.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub class: u32, // DeviceClass as u32
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub name: [u8; 24],          // e.g. "gpu0", "nvme0", "net0", "blk0"
    pub driver: [u8; 24],        // e.g. "apple-m5-gpu", "nvme", "virtio-net"
    pub mount_or_iface: [u8; 32], // e.g. "/", "/mnt/nvme0", "eth0"
}

impl DeviceRecord {
    pub const fn empty() -> Self {
        Self {
            id: DeviceId::INVALID,
            class: 0,
            pci_vendor: 0,
            pci_device: 0,
            name: [0; 24],
            driver: [0; 24],
            mount_or_iface: [0; 32],
        }
    }
}

pub const DMA_ACCESS_READ: u32 = 1 << 0;
pub const DMA_ACCESS_WRITE: u32 = 1 << 1;
pub const DMA_ACCESS_RW: u32 = DMA_ACCESS_READ | DMA_ACCESS_WRITE;

/// Result of `SyscallNr::DmaMap` / `SyscallNr::DmaRemap`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaMappingInfo {
    pub dma_cap: CapId,
    pub device_id: DeviceId,
    pub path_kind: u32, // 0 = ZeroCopyUnified, 1 = PciePeerToPeer, 2 = StagedVmoDma
    pub access: u32,
    pub dev_iova: u64,
    pub size_bytes: u64,
}
/// File -> Device DMA transfer report returned by `SyscallNr::DmaFileToGpu`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaReportAbi {
    pub gpu_iova: u64,
    pub bytes: u64,
    pub path_kind: u32, // 0 = ZeroCopyUnified, 1 = PciePeerToPeer, 2 = StagedVmoDma
    pub crc32c: u32,
}

/// Hardware display surface descriptor returned by `SyscallNr::GfxInfo`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxSurfaceInfo {
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub is_bgr: u32,
    pub backend_kind: u32, // 0 = DirectScanout, 1 = AppleM5Agx, 2 = AmdHsa
    pub _pad: u32,
    pub fb_phys: u64,
}

pub const GFX_OP_CLEAR_GRADIENT: u32 = 1;
pub const GFX_OP_RECT: u32 = 2;
pub const GFX_OP_ROUNDED_RECT: u32 = 3;
pub const GFX_OP_GLASS_PANEL: u32 = 4;
pub const GFX_OP_SHADOW: u32 = 5;
pub const GFX_OP_CIRCLE: u32 = 6;
pub const GFX_OP_LINE: u32 = 7;
pub const GFX_OP_ICON: u32 = 8;
pub const GFX_OP_CURSOR: u32 = 9;
pub const GFX_OP_PRESENT: u32 = 10;
/// Fast hardware-style cursor move: restores old cursor patch from backbuffer, draws crisp
/// cursor at `(x, y)` onto frontbuffer, and flushes ONLY the tiny dirty cursor rects (<0.05ms)!
pub const GFX_OP_CURSOR_MOVE: u32 = 11;
/// Begin rendering subsequent commands & text into retained offscreen layer `radius` (`1..=6`)
/// with surface size `(w, h)` cleared to transparent `0x0000_0000`.
pub const GFX_OP_LAYER_BEGIN: u32 = 12;
/// Finish rendering into the current retained layer and return target to the main backbuffer.
pub const GFX_OP_LAYER_END: u32 = 13;
/// Update retained layer `radius` screen translation `(x, y)` and visibility (`w`: 1=visible, 0=hidden)
/// in Z-order (`h` = z-index `0..=7`) with ZERO content re-rasterization!
pub const GFX_OP_LAYER_PLACE: u32 = 14;
/// Composite ONLY the accumulated dirty damage rectangle across wallpaper + placed layers,
/// stamp the arrow cursor, and flush ONLY that dirty rectangle to `virtio-gpu`!
pub const GFX_OP_COMPOSITE_FLUSH: u32 = 15;

/// Flags passed in `a2` of `SyscallNr::GfxSubmit`.
pub const GFX_SUBMIT_PRESENT: u64 = 0;
pub const GFX_SUBMIT_DEFER_PRESENT: u64 = 1;

/// Built-in crisp anti-aliased SDF vector icons rendered by `GFX_OP_ICON` (`cmd.radius = icon_id`).
pub const ICON_TERMINAL: u32 = 1;
pub const ICON_FILES: u32 = 2;
pub const ICON_CAMERA: u32 = 3;
pub const ICON_PHONE: u32 = 4;
pub const ICON_MESSAGES: u32 = 5;
pub const ICON_SECURITY: u32 = 6;
pub const ICON_SETTINGS: u32 = 7;
pub const ICON_MONITOR: u32 = 8;
pub const ICON_WIFI: u32 = 9;
pub const ICON_SIGNAL: u32 = 10;
pub const ICON_BATTERY: u32 = 11;
pub const ICON_LOCK: u32 = 12;
pub const ICON_KEYBOARD: u32 = 13;
pub const ICON_DINO: u32 = 14;
pub const ICON_FINGERPRINT: u32 = 15;
pub const ICON_BOLT: u32 = 16;
pub const ICON_SEARCH: u32 = 17;
pub const ICON_SEND: u32 = 18;
pub const ICON_CLOSE: u32 = 19;
pub const ICON_BACK: u32 = 20;
pub const ICON_MINIMIZE: u32 = 21;
pub const ICON_MAXIMIZE: u32 = 22;
pub const ICON_NFC: u32 = 23;
pub const ICON_NEARBY: u32 = 24;
pub const ICON_CARD: u32 = 25;
pub const ICON_SETUP: u32 = 26;
pub const ICON_CHECK: u32 = 27;
pub const ICON_BROWSER: u32 = 28;

/// Direct-to-hardware-buffer Loom graphics command submitted via `SyscallNr::GfxSubmit`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomGfxCmd {
    pub op: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub radius: u32,
    pub color0: u32, // RGBA8
    pub color1: u32, // RGBA8 secondary / border
}

/// Zero-copy dirty-rect client surface upload descriptor for `SyscallNr::GfxBlitLayer`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxSurfaceBlitAbi {
    pub layer_id: u32,
    pub src_stride: u32,
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
    pub is_bgr: u32,
    pub flags: u32,
    pub src_pixels_va: u64,
}

/// Capability and surface flags for `WindowHandleAbi::flags`.
pub const WIN_FLAG_BGR8: u32 = 1;
pub const WIN_FLAG_LOOM_GPU: u32 = 2;
pub const WIN_FLAG_GLASS_CHROME: u32 = 4;

/// Native OS Window Handle passed from `loom-ui` to external applications (e.g. Firefox).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowHandleAbi {
    pub window_id: u32,
    pub layer_id: u32,
    pub surface_vmo: CapId,
    pub event_channel: CapId,
    pub present_channel: CapId,
    pub gpu_device_id: DeviceId,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub scale_milli: u32,
    pub flags: u32,
    pub form_factor: u32,
}

/// Event kind discriminants for `WindowEventMsg::kind` (`0..=9` mirror `InputEventAbi`).
pub const WIN_EV_NONE: u32 = 0;
pub const WIN_EV_KEY_CHAR: u32 = 1;
pub const WIN_EV_KEY_ENTER: u32 = 2;
pub const WIN_EV_KEY_BACKSPACE: u32 = 3;
pub const WIN_EV_MOUSE_MOVE: u32 = 4;
pub const WIN_EV_MOUSE_BUTTON: u32 = 5;
pub const WIN_EV_TOUCH_DOWN: u32 = 6;
pub const WIN_EV_TOUCH_MOVE: u32 = 7;
pub const WIN_EV_TOUCH_UP: u32 = 8;
pub const WIN_EV_TOUCH_PINCH: u32 = 9;
pub const WIN_EV_RESIZE: u32 = 10;
pub const WIN_EV_FOCUS: u32 = 11;
pub const WIN_EV_CLOSE: u32 = 12;
pub const WIN_EV_OSK_HEIGHT: u32 = 13;

/// Modifier bit in `WindowEventMsg::mods` indicating a Swype/glide-committed character.
pub const WIN_MOD_SWYPE: u32 = 1 << 4;

/// Input and lifecycle event delivered over `WindowHandleAbi::event_channel`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowEventMsg {
    pub kind: u32,
    pub window_id: u32,
    pub a: u32,
    pub b: u32,
    pub mods: u32,
    pub _pad: u32,
    pub timestamp_ns: u64,
}

impl WindowEventMsg {
    pub const fn empty() -> Self {
        Self {
            kind: WIN_EV_NONE,
            window_id: 0,
            a: 0,
            b: 0,
            mods: 0,
            _pad: 0,
            timestamp_ns: 0,
        }
    }
}

/// Dirty-rect present commit sent over `WindowHandleAbi::present_channel`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPresentMsg {
    pub window_id: u32,
    pub layer_id: u32,
    pub dmg_x: u32,
    pub dmg_y: u32,
    pub dmg_w: u32,
    pub dmg_h: u32,
    pub loom_gpu_submitted: u32,
    pub frame_seq: u32,
}

impl LoomGfxCmd {
    pub const fn empty() -> Self {
        Self {
            op: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            radius: 0,
            color0: 0,
            color1: 0,
        }
    }
}

/// Permission kind for `SyscallNr::PermRequest` / `PermCheck`.
pub const PERM_KIND_DEVICE: u32 = 1;
pub const PERM_KIND_NET: u32 = 2;
pub const PERM_KIND_PATH: u32 = 3;

/// Decoded hardware keyboard/mouse/touch event returned by `SyscallNr::InputPoll`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEventAbi {
    /// 0=None, 1=KeyChar, 2=KeyEnter, 3=KeyBackspace, 4=MouseMove, 5=MouseButton,
    /// 6=TouchDown, 7=TouchMove, 8=TouchUp, 9=TouchPinch
    pub kind: u32,
    pub a: u32, // char / x / left(1=left,0=right) / pinch center_x
    pub b: u32, // 0 / y / pressed(1/0) / pinch delta_px (i32 as u32)
    pub _pad: u32,
}

/// Pending interactive user consent prompt returned to the trusted shell by `SyscallNr::PermPollPending`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConsentAbi {
    pub req_id: u32,
    pub uid: u32,
    pub perm_kind: u32,
    pub app_id_len: u32,
    pub path_len: u32,
    pub _pad: u32,
    pub arg0: u64,
    pub app_id: [u8; 24],
    pub path_arg: [u8; 32],
}

impl PendingConsentAbi {
    pub const fn empty() -> Self {
        Self {
            req_id: 0,
            uid: 0,
            perm_kind: 0,
            app_id_len: 0,
            path_len: 0,
            _pad: 0,
            arg0: 0,
            app_id: [0; 24],
            path_arg: [0; 32],
        }
    }
}

/// Hardware security & 4-class FBE status returned by `SyscallNr::SecStatus`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecStatusInfo {
    pub chip_name: [u8; 24],
    pub unlocked_mask: u32, // bit1=ClassD, bit2=ClassS, bit3=ClassC(AFU), bit4=ClassA(Vault)
    pub flags: u32,         // bit0=measured_boot, bit1=tpm2, bit2=sev_snp, bit3=apple_sep_pac
    pub pcr_root: [u8; 32],
}

/// Hardware attestation quote returned by `SyscallNr::SecAttest`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecAttestReport {
    pub pcr_root: [u8; 32],
    pub signature: [u8; 32],
    pub flags: u32,
    pub _pad: u32,
}

/// Uniform 6-argument syscall numbers shared across x86_64, aarch64, and riscv64.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallNr {
    DebugWrite = 0,
    TaskExit = 1,
    TaskYield = 2,
    TaskSpawn = 3,
    ClockNowNs = 4,
    SleepNs = 5,
    CoreLeaseAcquire = 6,
    CoreLeaseRelease = 7,
    DebugRead = 8,
    ProcGetArgs = 9,
    ProcSetTls = 10,
    ProcGetTls = 11,
    FutexWait = 12,
    FutexWake = 13,
    TaskWait = 14,
    ThreadCreate = 15,

    VmoCreate = 16,
    VmoMap = 17,
    VmoUnmap = 18,
    VmoPinDma = 19,
    DmaMap = 20,
    DmaRemap = 21,
    DmaUnmap = 22,
    VmoMapFile = 23,
    DevList = 24,
    DevLookup = 25,
    ThreadJoin = 26,
    TaskSpawnEx = 27,
    FaultHandlerRegister = 28,

    ChannelCreate = 32,
    ChannelSend = 33,
    ChannelRecv = 34,
    FenceCreate = 35,
    FenceSignal = 36,
    FenceWait = 37,
    PipeCreate = 38,

    FsOpen = 48,
    FsRead = 49,
    FsWrite = 50,
    FsClose = 51,
    FsStat = 52,
    FsList = 53,
    FsMkdir = 54,
    FsUnlink = 55,
    FsRename = 56,
    FsClone = 57,
    FsSnapshot = 58,
    FsSeek = 59,
    FsTruncate = 60,
    FsGetCwd = 61,
    FsChdir = 62,

    AccelQuery = 64,
    AccelCreateQueue = 65,
    AccelMapVmo = 66,
    AccelSubmit = 67,

    GfxBlitLayer = 76,

    NetInfo = 80,
    NetDhcp = 81,
    NetPing = 82,
    VppStats = 83,
    DmaFileToGpu = 84,
    NetTcpExchange = 85,
    NetSocket = 86,
    NetConnect = 87,
    NetSend = 88,
    NetRecv = 89,
    NetClose = 90,
    NetDnsLookup = 91,

    GfxInfo = 96,
    GfxSubmit = 97,
    GfxDrawText = 98,
    InputPoll = 99,

    SecStatus = 100,
    SecUnlockUser = 101,
    SecLockVault = 102,
    SecAttest = 103,
    PermRequest = 104,
    PermCheck = 105,
    PermRevokeApp = 106,
    PermPollPending = 107,
    PermDecide = 108,
}

#[repr(isize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    Ok = 0,
    Perm = -1,
    NoEnt = -2,
    Inval = -22,
    NoMem = -12,
    Fault = -14,
    Busy = -16,
    NoSys = -38,
    Again = -11,
    BadCap = -9,
}
