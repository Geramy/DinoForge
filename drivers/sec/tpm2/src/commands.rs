//! TCG TPM 2.0 command/response wire format, constants, and command builders.

/// TCG TPM 2.0 structure tags.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;

/// TCG TPM 2.0 command codes.
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const TPM_CC_SELF_TEST: u32 = 0x0000_0143;
pub const TPM_CC_STARTUP: u32 = 0x0000_0144;
pub const TPM_CC_NV_READ: u32 = 0x0000_014E;
pub const TPM_CC_QUOTE: u32 = 0x0000_0158;
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;

/// TCG TPM 2.0 response codes.
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_INITIALIZE: u32 = 0x0000_0100;

/// TCG TPM 2.0 algorithm, startup, hierarchy, and session constants.
pub const TPM_SU_CLEAR: u16 = 0x0000;
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECC: u16 = 0x0023;
pub const TPM_ALG_CFB: u16 = 0x0043;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

pub const TPM_RH_OWNER: u32 = 0x4000_0001;
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const TPM_SRK_HANDLE: u32 = 0x8100_0001;
pub const TPM_AK_HANDLE: u32 = 0x8101_0002;
pub const TPM_NV_HUK_INDEX: u32 = 0x0140_0001;

/// Standard TCG Storage Root Key (SRK) `TPMA_OBJECT` attributes:
/// `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | decrypt`.
pub const TPMA_OBJECT_SRK: u32 = 0x0003_0072;

/// TCG TPM 2.0 10-byte command/response header (serialized in big-endian on wire).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm2CmdHeader {
    /// `TPM_ST_NO_SESSIONS` (`0x8001`) or `TPM_ST_SESSIONS` (`0x8002`).
    pub tag: u16,
    /// Total command or response length in bytes (including this 10-byte header).
    pub size: u32,
    /// Command code (`TPM_CC_*`) for requests, or response code (`0` = `TPM_RC_SUCCESS`) for responses.
    pub code: u32,
}

impl Tpm2CmdHeader {
    pub const SIZE: usize = 10;

    pub const fn new(tag: u16, size: u32, code: u32) -> Self {
        Self { tag, size, code }
    }

    pub const fn to_be_bytes(&self) -> [u8; Self::SIZE] {
        let t = self.tag.to_be_bytes();
        let s = self.size.to_be_bytes();
        let c = self.code.to_be_bytes();
        [t[0], t[1], s[0], s[1], s[2], s[3], c[0], c[1], c[2], c[3]]
    }

    pub fn from_be_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE {
            return None;
        }
        let tag = u16::from_be_bytes([buf[0], buf[1]]);
        let size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let code = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        Some(Self { tag, size, code })
    }

    pub const fn is_success(&self) -> bool {
        self.code == TPM_RC_SUCCESS
    }
}

/// Builds a `TPM2_Startup(TPM_SU_CLEAR)` command buffer (12 bytes).
pub fn build_startup_clear() -> [u8; 12] {
    let mut cmd = [0u8; 12];
    let hdr = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 12, TPM_CC_STARTUP);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    cmd[10..12].copy_from_slice(&TPM_SU_CLEAR.to_be_bytes());
    cmd
}

/// Builds a `TPM2_SelfTest(fullTest)` command buffer (11 bytes).
pub fn build_self_test(full_test: bool) -> [u8; 11] {
    let mut cmd = [0u8; 11];
    let hdr = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 11, TPM_CC_SELF_TEST);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    cmd[10] = u8::from(full_test);
    cmd
}

/// Builds a `TPM2_GetRandom(bytes)` command buffer (12 bytes).
pub fn build_get_random(bytes: u16) -> [u8; 12] {
    let mut cmd = [0u8; 12];
    let hdr = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 12, TPM_CC_GET_RANDOM);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    cmd[10..12].copy_from_slice(&bytes.to_be_bytes());
    cmd
}

/// Builds a `TPM2_PCR_Extend` command buffer for a SHA-256 digest (65 bytes).
pub fn build_pcr_extend(pcr_idx: u8, digest: &[u8; 32]) -> [u8; 65] {
    let mut cmd = [0u8; 65];
    let hdr = Tpm2CmdHeader::new(TPM_ST_SESSIONS, 65, TPM_CC_PCR_EXTEND);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    // pcrHandle (u32 BE)
    cmd[10..14].copy_from_slice(&(pcr_idx as u32).to_be_bytes());
    // authorizationSize = 9 bytes (empty password session TPM_RS_PW)
    cmd[14..18].copy_from_slice(&9u32.to_be_bytes());
    cmd[18..22].copy_from_slice(&TPM_RS_PW.to_be_bytes());
    cmd[22..24].copy_from_slice(&0u16.to_be_bytes()); // nonceCaller size = 0
    cmd[24] = 0; // sessionAttributes = 0
    cmd[25..27].copy_from_slice(&0u16.to_be_bytes()); // hmac size = 0
    // TPML_DIGEST_VALUES: count = 1, TPMT_HA { TPM_ALG_SHA256, digest[32] }
    cmd[27..31].copy_from_slice(&1u32.to_be_bytes());
    cmd[31..33].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd[33..65].copy_from_slice(digest);
    cmd
}

/// Builds a `TPM2_PCR_Read` command buffer selecting one SHA-256 PCR (20 bytes).
pub fn build_pcr_read(pcr_idx: u8) -> [u8; 20] {
    let mut cmd = [0u8; 20];
    let hdr = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 20, TPM_CC_PCR_READ);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    // TPML_PCR_SELECTION: count = 1, hash = SHA256, sizeofSelect = 3, pcrSelect[3]
    cmd[10..14].copy_from_slice(&1u32.to_be_bytes());
    cmd[14..16].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd[16] = 3;
    if pcr_idx < 24 {
        cmd[17 + (pcr_idx / 8) as usize] = 1u8 << (pcr_idx & 7);
    }
    cmd
}

/// Builds a `TPM2_CreatePrimary` command creating an ECC NIST P-256 SRK under `TPM_RH_OWNER` (67 bytes).
pub fn build_create_primary_srk() -> [u8; 67] {
    let mut cmd = [0u8; 67];
    let hdr = Tpm2CmdHeader::new(TPM_ST_SESSIONS, 67, TPM_CC_CREATE_PRIMARY);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    // primaryHandle = TPM_RH_OWNER
    cmd[10..14].copy_from_slice(&TPM_RH_OWNER.to_be_bytes());
    // authorizationSize = 9 bytes (TPM_RS_PW)
    cmd[14..18].copy_from_slice(&9u32.to_be_bytes());
    cmd[18..22].copy_from_slice(&TPM_RS_PW.to_be_bytes());
    cmd[22..24].copy_from_slice(&0u16.to_be_bytes());
    cmd[24] = 0;
    cmd[25..27].copy_from_slice(&0u16.to_be_bytes());
    // inSensitive (TPM2B_SENSITIVE_CREATE: size=4, userAuth=0, data=0)
    cmd[27..29].copy_from_slice(&4u16.to_be_bytes());
    cmd[29..31].copy_from_slice(&0u16.to_be_bytes());
    cmd[31..33].copy_from_slice(&0u16.to_be_bytes());
    // inPublic (TPM2B_PUBLIC: size=26, ECC NIST-P256 SRK template)
    cmd[33..35].copy_from_slice(&26u16.to_be_bytes());
    cmd[35..37].copy_from_slice(&TPM_ALG_ECC.to_be_bytes());
    cmd[37..39].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd[39..43].copy_from_slice(&TPMA_OBJECT_SRK.to_be_bytes());
    cmd[43..45].copy_from_slice(&0u16.to_be_bytes()); // authPolicy.size = 0
    cmd[45..47].copy_from_slice(&TPM_ALG_AES.to_be_bytes());
    cmd[47..49].copy_from_slice(&128u16.to_be_bytes()); // symmetric keyBits = 128
    cmd[49..51].copy_from_slice(&TPM_ALG_CFB.to_be_bytes());
    cmd[51..53].copy_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme = NULL
    cmd[53..55].copy_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    cmd[55..57].copy_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf = NULL
    cmd[57..59].copy_from_slice(&0u16.to_be_bytes()); // unique.x.size = 0
    cmd[59..61].copy_from_slice(&0u16.to_be_bytes()); // unique.y.size = 0
    // outsideInfo (TPM2B_DATA: size=0)
    cmd[61..63].copy_from_slice(&0u16.to_be_bytes());
    // creationPCR (TPML_PCR_SELECTION: count=0)
    cmd[63..67].copy_from_slice(&0u32.to_be_bytes());
    cmd
}

/// Builds a `TPM2_NV_Read` command reading `size` bytes at `offset` from `nv_index` (35 bytes).
pub fn build_nv_read(nv_index: u32, size: u16, offset: u16) -> [u8; 35] {
    let mut cmd = [0u8; 35];
    let hdr = Tpm2CmdHeader::new(TPM_ST_SESSIONS, 35, TPM_CC_NV_READ);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    // authHandle = TPM_RH_OWNER
    cmd[10..14].copy_from_slice(&TPM_RH_OWNER.to_be_bytes());
    // nvIndex
    cmd[14..18].copy_from_slice(&nv_index.to_be_bytes());
    // authorizationSize = 9 bytes (TPM_RS_PW)
    cmd[18..22].copy_from_slice(&9u32.to_be_bytes());
    cmd[22..26].copy_from_slice(&TPM_RS_PW.to_be_bytes());
    cmd[26..28].copy_from_slice(&0u16.to_be_bytes());
    cmd[28] = 0;
    cmd[29..31].copy_from_slice(&0u16.to_be_bytes());
    // size, offset
    cmd[31..33].copy_from_slice(&size.to_be_bytes());
    cmd[33..35].copy_from_slice(&offset.to_be_bytes());
    cmd
}

/// Builds a `TPM2_FlushContext` command releasing a transient handle (14 bytes).
pub fn build_flush_context(handle: u32) -> [u8; 14] {
    let mut cmd = [0u8; 14];
    let hdr = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 14, TPM_CC_FLUSH_CONTEXT);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    cmd[10..14].copy_from_slice(&handle.to_be_bytes());
    cmd
}

/// Builds a `TPM2_Quote` command buffer over SHA-256 PCRs specified by `pcr_mask` (24-bit mask)
/// and a 16-byte attestation `nonce` (57 bytes).
pub fn build_quote(pcr_mask: u32, nonce: &[u8; 16]) -> [u8; 57] {
    let mut cmd = [0u8; 57];
    let hdr = Tpm2CmdHeader::new(TPM_ST_SESSIONS, 57, TPM_CC_QUOTE);
    cmd[0..10].copy_from_slice(&hdr.to_be_bytes());
    // signHandle (persistent Attestation Key handle)
    cmd[10..14].copy_from_slice(&TPM_AK_HANDLE.to_be_bytes());
    // authorizationSize = 9 bytes (TPM_RS_PW)
    cmd[14..18].copy_from_slice(&9u32.to_be_bytes());
    cmd[18..22].copy_from_slice(&TPM_RS_PW.to_be_bytes());
    cmd[22..24].copy_from_slice(&0u16.to_be_bytes());
    cmd[24] = 0;
    cmd[25..27].copy_from_slice(&0u16.to_be_bytes());
    // qualifyingData (TPM2B_DATA: u16 len + 16-byte nonce)
    cmd[27..29].copy_from_slice(&16u16.to_be_bytes());
    cmd[29..45].copy_from_slice(nonce);
    // inScheme (TPMT_SIG_SCHEME = TPM_ALG_NULL -> use AK default scheme)
    cmd[45..47].copy_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // PCRselect (TPML_PCR_SELECTION: count = 1, SHA256, 3-byte bitmap)
    cmd[47..51].copy_from_slice(&1u32.to_be_bytes());
    cmd[51..53].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd[53] = 3;
    cmd[54] = (pcr_mask & 0xFF) as u8;
    cmd[55] = ((pcr_mask >> 8) & 0xFF) as u8;
    cmd[56] = ((pcr_mask >> 16) & 0xFF) as u8;
    cmd
}
