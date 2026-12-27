//! Wi-Fi Aware (NAN) Service Discovery Frame (`OUI 50:6F:9A`, type `0x13`) parser.

use kernel_hal::HalError;

/// Wi-Fi Alliance NAN (Wi-Fi Aware) Action Frame constants.
pub const NAN_ACTION_CATEGORY_PUBLIC: u8 = 0x04;
pub const NAN_ACTION_VENDOR_SPECIFIC: u8 = 0x09;
pub const NAN_WFA_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
pub const NAN_OUI_TYPE_SDF: u8 = 0x13;
pub const NAN_ATTR_SERVICE_DESCRIPTOR: u8 = 0x03;

/// Decoded Wi-Fi Aware (NAN) Service Discovery Frame (`OUI 50:6F:9A`, type `0x13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NanServiceDiscovery {
    pub service_id: [u8; 6],
    pub instance_id: u8,
    pub requestor_instance_id: u8,
}

/// Parses a Wi-Fi Aware (NAN) Action Frame payload containing a Service Descriptor Attribute (`0x03`).
pub fn parse_wifi_aware_nan_sdf(frame: &[u8]) -> Result<NanServiceDiscovery, HalError> {
    if frame.len() < 6
        || frame[0] != NAN_ACTION_CATEGORY_PUBLIC
        || frame[1] != NAN_ACTION_VENDOR_SPECIFIC
        || frame[2..5] != NAN_WFA_OUI
        || frame[5] != NAN_OUI_TYPE_SDF
    {
        return Err(HalError::Unsupported);
    }
    let mut pos = 6usize;
    while pos + 3 <= frame.len() {
        let attr_id = frame[pos];
        let attr_len = u16::from_le_bytes([frame[pos + 1], frame[pos + 2]]) as usize;
        pos += 3;
        if pos + attr_len > frame.len() {
            return Err(HalError::InvalidAlignment);
        }
        if attr_id == NAN_ATTR_SERVICE_DESCRIPTOR && attr_len >= 8 {
            let mut service_id = [0u8; 6];
            service_id.copy_from_slice(&frame[pos..pos + 6]);
            return Ok(NanServiceDiscovery {
                service_id,
                instance_id: frame[pos + 6],
                requestor_instance_id: frame[pos + 7],
            });
        }
        pos += attr_len;
    }
    Err(HalError::Unsupported)
}
