
// --- USB Video Class (UVC 1.5) Control Request Codes ---
pub const UVC_SET_CUR: u8 = 0x01;
pub const UVC_GET_CUR: u8 = 0x81;

// --- USB Class-Specific Interface Request Types ---
pub const UVC_REQ_TYPE_SET_IFACE: u8 = 0x21;
pub const UVC_REQ_TYPE_GET_IFACE: u8 = 0xA1;

// --- Video Streaming (VS) Interface Control Selectors ---
pub const VS_PROBE_CONTROL: u8 = 0x01;
pub const VS_COMMIT_CONTROL: u8 = 0x02;

// --- Camera Terminal (CT) Control Selectors ---
pub const CT_AE_MODE_CONTROL: u8 = 0x02;
pub const CT_EXPOSURE_TIME_ABS: u8 = 0x04;

// --- Processing Unit (PU) Control Selectors ---
pub const PU_WB_TEMP_CONTROL: u8 = 0x0A;

/// Default UVC Camera Terminal entity ID, Processing Unit entity ID, and VC/VS interface numbers.
pub const UVC_DEFAULT_CT_ID: u8 = 0x01;
pub const UVC_DEFAULT_PU_ID: u8 = 0x02;
pub const UVC_DEFAULT_VC_IFACE: u8 = 0x00;
pub const UVC_DEFAULT_VS_IFACE: u8 = 0x01;

/// Exact 34-byte USB Video Class (`UVC 1.1` / `1.5` base) Video Probe & Commit Control payload.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UvcProbeCommit {
    pub bm_hint: u16,
    pub b_format_index: u8,
    pub b_frame_index: u8,
    pub dw_frame_interval: u32,
    pub w_key_frame_rate: u16,
    pub w_p_frame_rate: u16,
    pub w_comp_quality: u16,
    pub w_comp_window_size: u16,
    pub w_delay: u16,
    pub dw_max_video_frame_size: u32,
    pub dw_max_payload_transfer_size: u32,
    pub dw_clock_frequency: u32,
    pub bm_framing_info: u8,
    pub b_prefered_version: u8,
    pub b_min_version: u8,
    pub b_max_version: u8,
}

const _: () = assert!(core::mem::size_of::<UvcProbeCommit>() == 34);

impl UvcProbeCommit {
    /// Builds a UVC Probe/Commit structure for the requested `(width, height, fps)` stream.
    pub const fn for_stream(width: u32, height: u32, fps: u16) -> Self {
        let safe_fps = if fps == 0 { 30 } else { fps as u32 };
        let frame_interval_100ns = 10_000_000u32 / safe_fps;
        let max_frame_size = width.saturating_mul(height).saturating_mul(2); // YUY2 / NV12 16bpp
        Self {
            bm_hint: 0x0001u16.to_le(), // dwFrameInterval hint
            b_format_index: 1,
            b_frame_index: 1,
            dw_frame_interval: frame_interval_100ns.to_le(),
            w_key_frame_rate: 0,
            w_p_frame_rate: 0,
            w_comp_quality: 0,
            w_comp_window_size: 0,
            w_delay: 0,
            dw_max_video_frame_size: max_frame_size.to_le(),
            dw_max_payload_transfer_size: 3072u32.to_le(), // USB3 high-bandwidth ISO packet
            dw_clock_frequency: 48_000_000u32.to_le(),
            bm_framing_info: 0x03, // FID + EOF present
            b_prefered_version: 0x01,
            b_min_version: 0x01,
            b_max_version: 0x01,
        }
    }

    /// Serializes the 34-byte packed `UvcProbeCommit` into raw USB control transfer bytes.
    pub fn to_bytes(&self) -> [u8; 34] {
        // SAFETY: `UvcProbeCommit` is `#[repr(C, packed)]`, 34 bytes, all integer primitives.
        unsafe { core::mem::transmute_copy(self) }
    }

    /// Deserializes a 34-byte raw USB control transfer payload into `UvcProbeCommit`.
    pub fn from_bytes(raw: &[u8; 34]) -> Self {
        // SAFETY: `UvcProbeCommit` is `#[repr(C, packed)]`, 34 bytes, all integer primitives.
        unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) }
    }
}

/// Standard 8-byte USB Setup Packet for UVC 1.5 class-specific control transfers.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UvcControlSetup {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl UvcControlSetup {
    #[inline]
    pub const fn set_cur(control_selector: u8, entity_id: u8, iface: u8, len: u16) -> Self {
        Self {
            bm_request_type: UVC_REQ_TYPE_SET_IFACE,
            b_request: UVC_SET_CUR,
            w_value: (control_selector as u16) << 8,
            w_index: ((entity_id as u16) << 8) | (iface as u16),
            w_length: len,
        }
    }

    #[inline]
    pub const fn get_cur(control_selector: u8, entity_id: u8, iface: u8, len: u16) -> Self {
        Self {
            bm_request_type: UVC_REQ_TYPE_GET_IFACE,
            b_request: UVC_GET_CUR,
            w_value: (control_selector as u16) << 8,
            w_index: ((entity_id as u16) << 8) | (iface as u16),
            w_length: len,
        }
    }

    #[inline]
    pub const fn vs_probe_set(vs_iface: u8) -> Self {
        Self::set_cur(VS_PROBE_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn vs_probe_get(vs_iface: u8) -> Self {
        Self::get_cur(VS_PROBE_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn vs_commit_set(vs_iface: u8) -> Self {
        Self::set_cur(VS_COMMIT_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn ct_ae_mode_set(ct_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(CT_AE_MODE_CONTROL, ct_id, vc_iface, 1)
    }

    #[inline]
    pub const fn ct_exposure_abs_set(ct_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(CT_EXPOSURE_TIME_ABS, ct_id, vc_iface, 4)
    }

    #[inline]
    pub const fn pu_wb_temp_set(pu_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(PU_WB_TEMP_CONTROL, pu_id, vc_iface, 2)
    }
}

pub(super) const UVC_LOG_DEPTH: usize = 32;

