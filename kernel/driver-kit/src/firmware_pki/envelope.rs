use super::{FirmwarePkiError, SignedArtifactKind};
use alloc::vec::Vec;

/// 8-byte binary magic prefix identifying a signed DinoForgeOS Tier-1 firmware/driver envelope.
pub const FIRMWARE_ENVELOPE_MAGIC: [u8; 8] = *b"DFPKI1\0\0";
/// Envelope format version supported by [`FirmwareSignatureEnvelope`].
pub const FIRMWARE_ENVELOPE_VERSION: u16 = 1;
/// Fixed header size in bytes (`magic[8] + version[2] + kind[1] + flags[1] + 4*u32[16]`).
pub const FIRMWARE_ENVELOPE_HEADER_LEN: usize = 28;

/// Zero-copy `#![no_std]` view over a signed Tier-1 firmware blob, manifest, or driver envelope.
///
/// Binary layout (all integers little-endian):
/// - `0..8`:   magic `b"DFPKI1\0\0"`
/// - `8..10`:  version (`1u16`)
/// - `10`:     [`SignedArtifactKind`] (`1 = FirmwareBlob, 2 = FirmwareManifest, 3 = DriverModule`)
/// - `11`:     reserved flags (`0`)
/// - `12..16`: `payload_len: u32`
/// - `16..20`: `sig_der_len: u32`
/// - `20..24`: `leaf_cert_len: u32`
/// - `24..28`: `intermediate_cert_len: u32`
/// - followed by `payload`, `signature_der`, `leaf_cert_bytes`, and `intermediate_cert_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareSignatureEnvelope<'a> {
    pub kind: SignedArtifactKind,
    pub flags: u8,
    pub payload: &'a [u8],
    pub signature_der: &'a [u8],
    pub leaf_cert_bytes: &'a [u8],
    pub intermediate_cert_bytes: &'a [u8],
}

impl<'a> FirmwareSignatureEnvelope<'a> {
    /// Parses a binary signed firmware/driver envelope without copying payload or signatures.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FirmwarePkiError> {
        if bytes.len() < FIRMWARE_ENVELOPE_HEADER_LEN {
            return Err(FirmwarePkiError::MalformedEnvelope(
                "envelope shorter than 28-byte header",
            ));
        }
        if bytes[0..8] != FIRMWARE_ENVELOPE_MAGIC {
            return Err(FirmwarePkiError::MalformedEnvelope(
                "invalid firmware envelope magic",
            ));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != FIRMWARE_ENVELOPE_VERSION {
            return Err(FirmwarePkiError::MalformedEnvelope(
                "unsupported firmware envelope version",
            ));
        }
        let kind = SignedArtifactKind::from_u8(bytes[10]).ok_or(
            FirmwarePkiError::MalformedEnvelope("unknown signed artifact kind"),
        )?;
        let flags = bytes[11];

        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let sig_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
        let leaf_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
        let int_len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]) as usize;

        if sig_len == 0 || leaf_len == 0 {
            return Err(FirmwarePkiError::UnsignedArtifact);
        }

        let cursor = FIRMWARE_ENVELOPE_HEADER_LEN;
        let payload_end = cursor
            .checked_add(payload_len)
            .ok_or(FirmwarePkiError::MalformedEnvelope("payload length overflow"))?;
        let sig_end = payload_end
            .checked_add(sig_len)
            .ok_or(FirmwarePkiError::MalformedEnvelope("signature length overflow"))?;
        let leaf_end = sig_end
            .checked_add(leaf_len)
            .ok_or(FirmwarePkiError::MalformedEnvelope("leaf cert length overflow"))?;
        let int_end = leaf_end
            .checked_add(int_len)
            .ok_or(FirmwarePkiError::MalformedEnvelope(
                "intermediate cert length overflow",
            ))?;

        if bytes.len() != int_end {
            return Err(FirmwarePkiError::MalformedEnvelope(
                "envelope length mismatch",
            ));
        }

        Ok(Self {
            kind,
            flags,
            payload: &bytes[cursor..payload_end],
            signature_der: &bytes[payload_end..sig_end],
            leaf_cert_bytes: &bytes[sig_end..leaf_end],
            intermediate_cert_bytes: &bytes[leaf_end..int_end],
        })
    }

    /// Encodes a signed Tier-1 firmware/driver envelope (`#![no_std]` + `alloc`).
    pub fn encode(
        kind: SignedArtifactKind,
        payload: &[u8],
        signature_der: &[u8],
        leaf_cert_bytes: &[u8],
        intermediate_cert_bytes: &[u8],
    ) -> Result<Vec<u8>, FirmwarePkiError> {
        let p_len = u32::try_from(payload.len())
            .map_err(|_| FirmwarePkiError::MalformedEnvelope("payload exceeds u32"))?;
        let s_len = u32::try_from(signature_der.len())
            .map_err(|_| FirmwarePkiError::MalformedEnvelope("signature exceeds u32"))?;
        let l_len = u32::try_from(leaf_cert_bytes.len())
            .map_err(|_| FirmwarePkiError::MalformedEnvelope("leaf cert exceeds u32"))?;
        let i_len = u32::try_from(intermediate_cert_bytes.len())
            .map_err(|_| FirmwarePkiError::MalformedEnvelope("intermediate cert exceeds u32"))?;

        let total = FIRMWARE_ENVELOPE_HEADER_LEN
            + payload.len()
            + signature_der.len()
            + leaf_cert_bytes.len()
            + intermediate_cert_bytes.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&FIRMWARE_ENVELOPE_MAGIC);
        out.extend_from_slice(&FIRMWARE_ENVELOPE_VERSION.to_le_bytes());
        out.push(kind as u8);
        out.push(0);
        out.extend_from_slice(&p_len.to_le_bytes());
        out.extend_from_slice(&s_len.to_le_bytes());
        out.extend_from_slice(&l_len.to_le_bytes());
        out.extend_from_slice(&i_len.to_le_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(signature_der);
        out.extend_from_slice(leaf_cert_bytes);
        out.extend_from_slice(intermediate_cert_bytes);
        Ok(out)
    }
}
