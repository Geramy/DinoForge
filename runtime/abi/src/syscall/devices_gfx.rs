use super::core::CapId;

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

/// 1:1 Hardware Device Identifier matching `machine.toml` / `/etc/devices.toml`.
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
    pub class: u32,
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub name: [u8; 24],
    pub driver: [u8; 24],
    pub mount_or_iface: [u8; 32],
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
    pub path_kind: u32,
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
    pub path_kind: u32,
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
    pub backend_kind: u32,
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
pub const GFX_OP_CURSOR_MOVE: u32 = 11;
pub const GFX_OP_LAYER_BEGIN: u32 = 12;
pub const GFX_OP_LAYER_END: u32 = 13;
pub const GFX_OP_LAYER_PLACE: u32 = 14;
pub const GFX_OP_COMPOSITE_FLUSH: u32 = 15;

pub const GFX_SUBMIT_PRESENT: u64 = 0;
pub const GFX_SUBMIT_DEFER_PRESENT: u64 = 1;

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
    pub color0: u32,
    pub color1: u32,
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
