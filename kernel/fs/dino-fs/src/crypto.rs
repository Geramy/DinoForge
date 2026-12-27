use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use kernel_hal::{HalError, crc32c_sw};

use crate::aead::AeadMac;
use crate::layout::{DINOFS_VERSION, DinoInode, DinoSuperblock, MAX_INODES};

static CRC32C_FN: AtomicUsize = AtomicUsize::new(0);
static FBE_CIPHER_FN: AtomicUsize = AtomicUsize::new(0);
static VOLUME_KEY_SET: AtomicBool = AtomicBool::new(false);
static VOLUME_KEY_WORDS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// Fallback domain-separated base key material used only before `set_volume_key()` is provisioned
/// from `SecurityEngine`'s hardware unique key (HUK).
const AEAD_DEFAULT_KEY: [u8; 32] = *b"DinoFS-v3-ChaCha20-Poly1305-Key!";
const AEAD_KEY_NONCE_MASK: u64 = 0xA5A5_5A5A_D1B0_F503;

/// Installs the target ISA's hardware-accelerated CRC32C implementation (SSE4.2 / ARMv8 CRC32CX).
pub fn set_crc32c_accelerator(f: fn(&[u8]) -> u32) {
    CRC32C_FN.store(f as usize, Ordering::Release);
}

/// Installs the hardware-backed 4-class FBE cipher callback (`SecurityEngine::transform_fbe`).
pub fn set_fbe_cipher(f: fn(u8, u16, u64, &mut [u8]) -> Result<(), HalError>) {
    FBE_CIPHER_FN.store(f as usize, Ordering::Release);
}

/// Clears any registered FBE cipher callback, reverting to pass-through mode.
pub fn clear_fbe_cipher() {
    FBE_CIPHER_FN.store(0, Ordering::Release);
}

/// Provisions the 256-bit volume master key (derived from `SecurityEngine` HUK) used for
/// ChaCha20-Poly1305 AEAD key derivation.
pub fn set_volume_key(key: [u8; 32]) {
    for (i, chunk) in key.chunks_exact(8).enumerate() {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        VOLUME_KEY_WORDS[i].store(word, Ordering::Release);
    }
    VOLUME_KEY_SET.store(true, Ordering::Release);
}

/// Clears the provisioned volume master key back to the default key (zeroizing stored key words).
pub fn clear_volume_key() {
    VOLUME_KEY_SET.store(false, Ordering::Release);
    for w in &VOLUME_KEY_WORDS {
        w.store(0, Ordering::Release);
    }
}

/// Returns the active 256-bit volume master key (or default key if not yet provisioned).
pub fn volume_key() -> [u8; 32] {
    if !VOLUME_KEY_SET.load(Ordering::Acquire) {
        return AEAD_DEFAULT_KEY;
    }
    let mut key = [0u8; 32];
    for (i, w) in VOLUME_KEY_WORDS.iter().enumerate() {
        key[i * 8..(i + 1) * 8].copy_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
    }
    key
}

#[inline]
pub(crate) fn apply_fbe(
    class: u8,
    owner_id: u16,
    file_nonce: u64,
    buf: &mut [u8],
) -> Result<(), HalError> {
    if class == 0 || buf.is_empty() {
        return Ok(());
    }
    let ptr = FBE_CIPHER_FN.load(Ordering::Acquire);
    if ptr == 0 {
        return Ok(());
    }
    let f: fn(u8, u16, u64, &mut [u8]) -> Result<(), HalError> =
        unsafe { core::mem::transmute(ptr) };
    f(class, owner_id, file_nonce, buf)
}

/// Infers the default 4-class FBE protection class from DinoForgeOS's root hierarchy:
/// - `config/*`               -> Class D (Device-Protected / Android DE)
/// - `data/services/<svc>/*`  -> Class S (Per-Service Isolated)
/// - `users/<u>/vault/*`      -> Class A (Complete Protection Vault — zeroized on lock!)
/// - `users/<u>/*`            -> Class C (After-First-Unlock / Android CE)
pub fn infer_protection_class(path: &str) -> (u8, u16) {
    if path.starts_with("config/") {
        (1, 0)
    } else if let Some(rest) = path.strip_prefix("data/services/") {
        let sid = if rest.starts_with("userd") {
            1
        } else if rest.starts_with("sessiond") {
            2
        } else {
            3
        };
        (2, sid)
    } else if path.starts_with("users/") {
        if path.contains("/vault") {
            (4, 1000)
        } else {
            (3, 1000)
        }
    } else {
        (0, 0)
    }
}

/// Dispatches to the ISA-accelerated CRC32C registered via `Arch::crc32c`, or portable fallback.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    let f_ptr = CRC32C_FN.load(Ordering::Acquire);
    if f_ptr != 0 {
        let f: fn(&[u8]) -> u32 = unsafe { core::mem::transmute(f_ptr) };
        f(data)
    } else {
        crc32c_sw(data)
    }
}

pub(crate) fn superblock_checksum(sb: &DinoSuperblock) -> u32 {
    let mut copy = *sb;
    copy.crc32c = 0;
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&copy as *const DinoSuperblock) as *const u8,
            core::mem::size_of::<DinoSuperblock>(),
        )
    };
    crc32c(bytes)
}

pub(crate) fn inode_table_checksum(inodes: &[DinoInode; MAX_INODES]) -> u32 {
    let bytes = unsafe {
        core::slice::from_raw_parts(
            inodes.as_ptr() as *const u8,
            MAX_INODES * core::mem::size_of::<DinoInode>(),
        )
    };
    crc32c(bytes)
}

/// Builds the 24-byte AEAD Additional Authenticated Data bound to protection class, owner,
/// start block, size, and monotonic `write_epoch`.
pub fn build_aead_aad(
    prot_class: u8,
    owner_id: u16,
    start_block: u64,
    size_bytes: u32,
    write_epoch: u64,
) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[0] = prot_class;
    aad[1] = DINOFS_VERSION as u8;
    aad[2..4].copy_from_slice(&owner_id.to_le_bytes());
    aad[4..12].copy_from_slice(&start_block.to_le_bytes());
    aad[12..16].copy_from_slice(&size_bytes.to_le_bytes());
    aad[16..24].copy_from_slice(&write_epoch.to_le_bytes());
    aad
}

/// Builds a 96-bit ChaCha20-Poly1305 nonce mixing `(prot_class, owner_id, start_block)` with the
/// persistent monotonic 64-bit `write_epoch`, ensuring block reclamation NEVER reuses a nonce.
pub fn build_aead_nonce(
    prot_class: u8,
    owner_id: u16,
    start_block: u64,
    write_epoch: u64,
) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let domain_mix =
        (start_block as u32) ^ ((prot_class as u32) << 24) ^ ((owner_id as u32) << 8);
    nonce[0..4].copy_from_slice(&domain_mix.to_le_bytes());
    nonce[4..12].copy_from_slice(&write_epoch.to_le_bytes());
    nonce
}

#[inline]
pub(crate) fn block_fbe_nonce(phys_block: u64, write_epoch: u64) -> u64 {
    phys_block ^ write_epoch.rotate_left(17)
}

/// Derives the per-file RFC 8439 ChaCha20-Poly1305 MAC accumulator bound to the active volume
/// master key, FBE protection class, owner ID, extent start block, and monotonic `write_epoch`.
pub(crate) fn init_file_aead(
    prot_class: u8,
    owner_id: u16,
    start_block: u64,
    size_bytes: u32,
    write_epoch: u64,
) -> Result<AeadMac, HalError> {
    let mut key = volume_key();
    // Bind MAC key to the active FBE class key (also rejects locked classes immediately)
    apply_fbe(
        prot_class,
        owner_id,
        start_block ^ write_epoch ^ AEAD_KEY_NONCE_MASK,
        &mut key,
    )?;
    let nonce = build_aead_nonce(prot_class, owner_id, start_block, write_epoch);
    let aad = build_aead_aad(prot_class, owner_id, start_block, size_bytes, write_epoch);
    let mut mac = AeadMac::from_chacha20_key(&key, &nonce);
    mac.update_aad(&aad);
    Ok(mac)
}
