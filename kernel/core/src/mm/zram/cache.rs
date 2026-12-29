use alloc::vec::Vec;
use core::marker::PhantomData;

use crate::sync::{SpinLock, SpinLockGuard};

use super::lz4::{Lz4Scratch, compress_page, decompress_page};
use super::simd::{PortableZramSimd, ZramSimdBackend};
use super::slab::{AllocSlabBackend, SlabBackend, ZPoolHandle, ZPoolStats};
use super::zpool::ZPool;
use super::{
    CompressOutcome, StoreOutcome, ZRAM_MAX_COMPRESSED_BYTES, ZRAM_PAGE_SIZE, ZramError,
    ZramPolicy, ZramStats,
};

#[derive(Clone, Copy)]
enum ZramSlot {
    Empty,
    Zero,
    Compressed(ZPoolHandle),
    Bypass(*mut u8),
}

/// Complete 4 KiB in-RAM page store combining zero-page elision, LZ4 compression,
/// incompressible-page bypass, and [`ZPool`] slab packing.
pub struct ZramSwapCache<S: ZramSimdBackend = PortableZramSimd, B: SlabBackend = AllocSlabBackend> {
    zpool: ZPool<B>,
    slots: Vec<ZramSlot>,
    staging: [u8; ZRAM_MAX_COMPRESSED_BYTES],
    zero_pages: usize,
    compressed_pages: usize,
    bypass_pages: usize,
    policy: ZramPolicy,
    synced_epoch: u64,
    explicit_policy: bool,
    _simd: PhantomData<S>,
}

unsafe impl<S: ZramSimdBackend, B: SlabBackend + Send> Send for ZramSwapCache<S, B> {}
unsafe impl<S: ZramSimdBackend, B: SlabBackend + Sync> Sync for ZramSwapCache<S, B> {}

impl ZramSwapCache<PortableZramSimd, AllocSlabBackend> {
    /// Creates an empty swap cache with the portable SWAR backend and global `alloc` slabs.
    pub const fn new() -> Self {
        Self::with_backend(AllocSlabBackend)
    }
}

impl Default for ZramSwapCache<PortableZramSimd, AllocSlabBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: ZramSimdBackend, B: SlabBackend> ZramSwapCache<S, B> {
    /// Creates an empty swap cache backed by `backend`.
    pub const fn with_backend(backend: B) -> Self {
        Self {
            zpool: ZPool::with_backend(backend),
            slots: Vec::new(),
            staging: [0u8; ZRAM_MAX_COMPRESSED_BYTES],
            zero_pages: 0,
            compressed_pages: 0,
            bypass_pages: 0,
            policy: ZramPolicy::default_unbounded(),
            synced_epoch: 0,
            explicit_policy: false,
            _simd: PhantomData,
        }
    }

    pub fn set_policy(&mut self, policy: ZramPolicy) {
        self.policy = policy;
        self.explicit_policy = true;
        let bypass_bytes = self.bypass_pages.saturating_mul(ZRAM_PAGE_SIZE);
        self.zpool
            .set_max_bytes(policy.max_bytes.saturating_sub(bypass_bytes));
    }

    pub fn sync_policy_from_sysconfig(&mut self) {
        if self.explicit_policy || !crate::sysconfig_rt::live_slabs_active() {
            return;
        }
        let ep = crate::sysconfig_rt::active_epoch();
        if self.synced_epoch != ep {
            self.policy = crate::sysconfig_rt::current_zram_policy();
            self.synced_epoch = ep;
        }
        let bypass_bytes = self.bypass_pages.saturating_mul(ZRAM_PAGE_SIZE);
        self.zpool
            .set_max_bytes(self.policy.max_bytes.saturating_sub(bypass_bytes));
    }

    pub fn effective_policy(&mut self) -> ZramPolicy {
        self.sync_policy_from_sysconfig();
        self.policy
    }

    /// Creates a swap cache pre-sized for `num_slots` logical pages.
    pub fn with_capacity(num_slots: usize, backend: B) -> Self {
        let mut cache = Self::with_backend(backend);
        cache.slots.resize(num_slots, ZramSlot::Empty);
        cache
    }

    /// Stores `page` at `slot`, overwriting any prior page stored at `slot`.
    pub fn store_page(
        &mut self,
        slot: usize,
        page: &[u8; ZRAM_PAGE_SIZE],
    ) -> Result<StoreOutcome, ZramError> {
        let mut scratch = Lz4Scratch::new();
        self.store_page_with_scratch(slot, page, &mut scratch)
    }

    /// Stores `page` at `slot` using an explicit per-CPU [`Lz4Scratch`] (zero stack hash table).
    pub fn store_page_with_scratch(
        &mut self,
        slot: usize,
        page: &[u8; ZRAM_PAGE_SIZE],
        scratch: &mut Lz4Scratch,
    ) -> Result<StoreOutcome, ZramError> {
        if slot == usize::MAX {
            return Err(ZramError::SlotOutOfRange);
        }
        if slot >= self.slots.len() {
            self.slots.resize(slot + 1, ZramSlot::Empty);
        }

        let _ = self.clear_slot(slot)?;
        self.sync_policy_from_sysconfig();

        if !self.policy.enabled || self.policy.max_pct == 0 {
            let raw_ptr = self
                .zpool
                .backend_mut()
                .alloc_slab(1)
                .ok_or(ZramError::OutOfMemory)?;
            unsafe {
                S::copy_nonoverlapping(raw_ptr, page.as_ptr(), ZRAM_PAGE_SIZE);
            }
            self.slots[slot] = ZramSlot::Bypass(raw_ptr);
            self.bypass_pages += 1;
            return Ok(StoreOutcome::BypassedUncompressed);
        }

        let bypass_bytes = self.bypass_pages.saturating_mul(ZRAM_PAGE_SIZE);
        self.zpool
            .set_max_bytes(self.policy.max_bytes.saturating_sub(bypass_bytes));

        match compress_page::<S>(page, &mut self.staging, scratch) {
            CompressOutcome::Zero => {
                self.slots[slot] = ZramSlot::Zero;
                self.zero_pages += 1;
                Ok(StoreOutcome::Zero)
            }
            CompressOutcome::Compressed(len) => {
                let handle = self.zpool.store(&self.staging[..len])?;
                let slot_bytes = handle.slot_bytes();
                self.slots[slot] = ZramSlot::Compressed(handle);
                self.compressed_pages += 1;
                Ok(StoreOutcome::Compressed {
                    compressed_bytes: len,
                    slot_bytes,
                })
            }
            CompressOutcome::Incompressible => {
                let total_after_bypass = self
                    .zpool
                    .stats()
                    .allocated_slab_bytes
                    .saturating_add(bypass_bytes)
                    .saturating_add(ZRAM_PAGE_SIZE);
                if total_after_bypass > self.policy.max_bytes {
                    return Err(ZramError::OutOfMemory);
                }
                let raw_ptr = self
                    .zpool
                    .backend_mut()
                    .alloc_slab(1)
                    .ok_or(ZramError::OutOfMemory)?;
                unsafe {
                    S::copy_nonoverlapping(raw_ptr, page.as_ptr(), ZRAM_PAGE_SIZE);
                }
                self.slots[slot] = ZramSlot::Bypass(raw_ptr);
                self.bypass_pages += 1;
                Ok(StoreOutcome::BypassedUncompressed)
            }
        }
    }

    /// Reads and decompresses `slot` into `out`.
    pub fn read_page(
        &self,
        slot: usize,
        out: &mut [u8; ZRAM_PAGE_SIZE],
    ) -> Result<bool, ZramError> {
        let Some(&entry) = self.slots.get(slot) else {
            return Ok(false);
        };
        match entry {
            ZramSlot::Empty => Ok(false),
            ZramSlot::Zero => {
                unsafe { S::zero_page(out.as_mut_ptr()) };
                Ok(true)
            }
            ZramSlot::Compressed(handle) => {
                let compressed = self.zpool.get_slice(handle)?;
                decompress_page::<S>(compressed, out)?;
                Ok(true)
            }
            ZramSlot::Bypass(raw_ptr) => {
                unsafe { S::copy_nonoverlapping(out.as_mut_ptr(), raw_ptr, ZRAM_PAGE_SIZE) };
                Ok(true)
            }
        }
    }

    /// Frees `slot`, returning `Ok(true)` if an entry was present.
    pub fn free_page(&mut self, slot: usize) -> Result<bool, ZramError> {
        if slot >= self.slots.len() {
            return Ok(false);
        }
        self.clear_slot(slot)
    }

    fn clear_slot(&mut self, slot: usize) -> Result<bool, ZramError> {
        let entry = self.slots[slot];
        self.slots[slot] = ZramSlot::Empty;
        match entry {
            ZramSlot::Empty => Ok(false),
            ZramSlot::Zero => {
                self.zero_pages -= 1;
                Ok(true)
            }
            ZramSlot::Compressed(handle) => {
                self.zpool.free(handle)?;
                self.compressed_pages -= 1;
                Ok(true)
            }
            ZramSlot::Bypass(raw_ptr) => {
                unsafe { self.zpool.backend_mut().free_slab(raw_ptr, 1) };
                self.bypass_pages -= 1;
                Ok(true)
            }
        }
    }

    #[inline]
    pub fn zpool_stats(&self) -> ZPoolStats {
        self.zpool.stats()
    }

    #[inline]
    pub fn stats(&self) -> ZramStats {
        let zs = self.zpool.stats();
        let total_pages = self.zero_pages + self.compressed_pages + self.bypass_pages;
        ZramStats {
            zero_pages: self.zero_pages,
            compressed_pages: self.compressed_pages,
            bypass_pages: self.bypass_pages,
            raw_stored_bytes: total_pages * ZRAM_PAGE_SIZE,
            zpool_used_bytes: zs.used_bytes,
            zpool_allocated_bytes: zs.allocated_slab_bytes,
            bypass_bytes: self.bypass_pages * ZRAM_PAGE_SIZE,
            simd_engine: S::ENGINE_NAME,
        }
    }

    /// Returns the compression ratio scaled by 1000 (`2500` == `2.500x`) across stored pages.
    pub fn compression_ratio_milli(&self) -> u64 {
        let st = self.stats();
        let denom = st.zpool_allocated_bytes + st.bypass_bytes;
        if st.raw_stored_bytes == 0 || denom == 0 {
            return if st.zero_pages > 0 { u64::MAX } else { 1000 };
        }
        ((st.raw_stored_bytes as u64) * 1000) / (denom as u64)
    }

    #[inline]
    pub fn backend(&self) -> &B {
        self.zpool.backend()
    }
}

impl<S: ZramSimdBackend, B: SlabBackend> Drop for ZramSwapCache<S, B> {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let ZramSlot::Bypass(ptr) = *slot {
                unsafe { self.zpool.backend_mut().free_slab(ptr, 1) };
                *slot = ZramSlot::Empty;
            }
        }
    }
}

/// SpinLock-protected [`ZramSwapCache`] wrapper for kernel MM subsystems.
pub struct LockedZram<S: ZramSimdBackend = PortableZramSimd, B: SlabBackend = AllocSlabBackend> {
    inner: SpinLock<ZramSwapCache<S, B>>,
}

impl LockedZram<PortableZramSimd, AllocSlabBackend> {
    pub const fn new() -> Self {
        Self {
            inner: SpinLock::new(ZramSwapCache::new()),
        }
    }
}

impl Default for LockedZram<PortableZramSimd, AllocSlabBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: ZramSimdBackend, B: SlabBackend> LockedZram<S, B> {
    pub const fn with_backend(backend: B) -> Self {
        Self {
            inner: SpinLock::new(ZramSwapCache::with_backend(backend)),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, ZramSwapCache<S, B>> {
        self.inner.lock()
    }
}
