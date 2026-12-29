use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

use drv_sec_tpm2::ChaChaShaCsprng;
use kernel_driver_kit::sec_crtp::SecurityHw;
use kernel_hal::Arch;

/// Errors returned by ephemeral-key swap encryption, batch DMA, and tamper-checked swap-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapDmaError {
    /// Hardware/HAL entropy source yielded no usable entropy; weak constant fallback refused.
    EntropyUnavailable,
    /// Ephemeral swap key has already been zeroized on shutdown.
    KeyZeroized,
    /// Batch slab directory or 63,936-byte payload capacity is full.
    SlabFull,
    /// Cannot seal or submit an empty swap slab.
    SlabEmpty,
    /// Page entry size or alignment is invalid.
    InvalidEntrySize,
    /// ChaCha20-Poly1305 AEAD tag verification failed (bit flip, tamper, or corruption).
    AuthTagMismatch,
    /// Slab header magic, version, slab_id, lba, or epoch mismatch.
    CorruptSlabHeader,
    /// Requested `(pid, page_va)` is not present in the swap index or slab directory.
    PageNotFound,
    /// LZ4 decompression of a verified compressed extent failed.
    DecompressFailed,
    /// Physical frame or slab buffer allocation failed.
    OutOfMemory,
    /// Underlying block DMA channel reported an error.
    DmaFailed,
    /// Caller PID does not own the requested swap page entry.
    PermissionDenied,
    /// Backing swap LBA range exhausted.
    LbaOutOfBounds,
}

/// Honest provenance classification for an [`EphemeralSwapKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapEntropyQuality {
    /// Seeded from genuine hardware RNG silicon (`SecurityHw::hw_capabilities().hw_rng == true`).
    HardwareSeeded,
    /// Seeded from software CSPRNG + HAL monotonic timer ticks / CPU ID / runtime jitter
    /// because no hardware TRNG was reported.
    SoftwareEntropy,
}

/// Static trait providing 256-bit initial entropy to seed [`EphemeralSwapKey`].
pub trait SwapEntropySource {
    /// Samples 32 bytes of seed entropy along with its honest provenance.
    /// Must return `None` if no real entropy is available (never forge or hardcode weak keys).
    fn sample_entropy(&mut self) -> Option<([u8; 32], SwapEntropyQuality)>;
}

/// [`SwapEntropySource`] adapter over any [`SecurityHw`] silicon driver (TPM2 / AMD PSP / Apple SEP).
pub struct SecurityHwEntropySource<'a, H: SecurityHw>(pub &'a mut H);

impl<H: SecurityHw> SwapEntropySource for SecurityHwEntropySource<'_, H> {
    fn sample_entropy(&mut self) -> Option<([u8; 32], SwapEntropyQuality)> {
        let caps = self.0.hw_capabilities();
        let raw = self.0.hw_random_32();
        if raw.iter().all(|&b| b == 0) {
            return None;
        }
        let quality = if caps.hw_rng {
            SwapEntropyQuality::HardwareSeeded
        } else {
            SwapEntropyQuality::SoftwareEntropy
        };
        Some((raw, quality))
    }
}

/// Ephemeral per-boot 256-bit ChaCha20-Poly1305 swap key.
pub struct EphemeralSwapKey {
    key: [u8; 32],
    active: bool,
    quality: SwapEntropyQuality,
    generation: u64,
}

impl EphemeralSwapKey {
    /// Generates a fresh ephemeral 256-bit swap key from `src` mixed with HAL `timer_ticks()`
    /// and `cpu_id()` via `ChaChaShaCsprng`. Fails honestly if `src` yields no entropy.
    pub fn generate<A: Arch, E: SwapEntropySource>(
        src: &mut E,
        generation: u64,
    ) -> Result<Self, SwapDmaError> {
        let (mut raw_seed, quality) = src
            .sample_entropy()
            .ok_or(SwapDmaError::EntropyUnavailable)?;
        if raw_seed.iter().all(|&b| b == 0) {
            return Err(SwapDmaError::EntropyUnavailable);
        }

        let mut prng = ChaChaShaCsprng::new(b"dinoforge.mm.swap_dma.ephemeral_key.v1");
        prng.seed_entropy(&raw_seed);
        for b in raw_seed.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }

        let mut hal_mix = [0u8; 24];
        hal_mix[0..8].copy_from_slice(&A::timer_ticks().to_le_bytes());
        hal_mix[8..12].copy_from_slice(&A::cpu_id().0.to_le_bytes());
        hal_mix[12..16].copy_from_slice(&(A::PAGE_SIZE as u32).to_le_bytes());
        hal_mix[16..24].copy_from_slice(&generation.to_le_bytes());
        prng.seed_entropy(&hal_mix);
        for b in hal_mix.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }

        let key = prng.next_32();
        if key.iter().all(|&b| b == 0) {
            return Err(SwapDmaError::EntropyUnavailable);
        }

        Ok(Self {
            key,
            active: true,
            quality,
            generation,
        })
    }

    /// Convenience constructor seeding directly from any [`SecurityHw`] device.
    pub fn from_security_hw<A: Arch, H: SecurityHw>(
        hw: &mut H,
        generation: u64,
    ) -> Result<Self, SwapDmaError> {
        let mut src = SecurityHwEntropySource(hw);
        Self::generate::<A, _>(&mut src, generation)
    }

    #[inline]
    pub const fn quality(&self) -> SwapEntropyQuality {
        self.quality
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns `true` iff the key has been explicitly zeroized and every key byte is `0`.
    pub fn is_zeroized(&self) -> bool {
        !self.active && self.key.iter().all(|&b| b == 0)
    }

    #[inline]
    pub(super) fn key_bytes(&self) -> Result<&[u8; 32], SwapDmaError> {
        if !self.active {
            return Err(SwapDmaError::KeyZeroized);
        }
        Ok(&self.key)
    }

    /// Explicitly overwrites key material in RAM using volatile stores and marks the key dead.
    pub fn zeroize(&mut self) {
        self.active = false;
        for b in self.key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for EphemeralSwapKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for EphemeralSwapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralSwapKey")
            .field("active", &self.active)
            .field("quality", &self.quality)
            .field("generation", &self.generation)
            .field("key", &"[REDACTED]")
            .finish()
    }
}
