use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use kernel_dino_fs::aead::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt};
use kernel_hal::{Arch, FrameAllocator, PageTable, VirtAddr};
use runtime_abi::syscall::Errno;

use super::aspace::DemandAddressSpace;
use super::types::{
    DEMAND_PAGE_SIZE, PageBacking, PagingEvictionStats, SwapExtent, ZHandle,
};
use crate::mm::zram::{
    AllocSlabBackend, Lz4Scratch, PortableZramSimd, SlabBackend, ZRAM_MAX_COMPRESSED_BYTES,
    ZRAM_PAGE_SIZE, ZPool, ZPoolStats, ZramPolicy, ZramSimdBackend,
};

struct SwapSlotEntry {
    data: *mut u8,
    len: u32,
    epoch: u32,
    tag: [u8; 16],
    page_va: u64,
}

/// Per-pager ZRAM compression pool + ChaCha20-Poly1305 authenticated swap-slab store
/// backing [`PageBacking::Compressed`] and [`PageBacking::EncryptedSwap`].
pub struct ZramPager<S: ZramSimdBackend = PortableZramSimd, B: SlabBackend = AllocSlabBackend> {
    pub(super) zpool: ZPool<B>,
    pub(super) scratch: Lz4Scratch,
    pub(super) staging: [u8; ZRAM_MAX_COMPRESSED_BYTES],
    swap_slots: BTreeMap<u64, SwapSlotEntry>,
    next_swap_slot: u64,
    next_epoch: u32,
    swap_key: [u8; 32],
    pub(super) policy: ZramPolicy,
    synced_epoch: u64,
    explicit_policy: bool,
    pub stats: PagingEvictionStats,
    _simd: core::marker::PhantomData<S>,
}

unsafe impl<S: ZramSimdBackend, B: SlabBackend + Send> Send for ZramPager<S, B> {}
unsafe impl<S: ZramSimdBackend, B: SlabBackend + Sync> Sync for ZramPager<S, B> {}

impl ZramPager<PortableZramSimd, AllocSlabBackend> {
    /// Creates an empty [`ZramPager`] using [`PortableZramSimd`] and [`AllocSlabBackend`].
    pub const fn new() -> Self {
        Self::with_backend(AllocSlabBackend)
    }
}

impl Default for ZramPager<PortableZramSimd, AllocSlabBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: ZramSimdBackend, B: SlabBackend> ZramPager<S, B> {
    const DEFAULT_SWAP_KEY: [u8; 32] = [
        0xD1, 0x40, 0xF0, 0x46, 0xE0, 0x5A, 0xE0, 0x20, 0x5A, 0x3C, 0x91, 0x7E, 0xA4, 0x55, 0xC8,
        0x19, 0x3F, 0x72, 0x8B, 0xD3, 0x04, 0xE6, 0x67, 0x92, 0x11, 0x29, 0x4C, 0x7A, 0x83, 0xB5,
        0xCE, 0xF1,
    ];

    /// Creates a [`ZramPager`] with a custom [`SlabBackend`].
    pub const fn with_backend(backend: B) -> Self {
        Self::with_swap_key(Self::DEFAULT_SWAP_KEY, backend)
    }

    /// Creates a [`ZramPager`] with an explicit 256-bit ChaCha20-Poly1305 swap key and [`SlabBackend`].
    pub const fn with_swap_key(swap_key: [u8; 32], backend: B) -> Self {
        Self {
            zpool: ZPool::with_backend(backend),
            scratch: Lz4Scratch::new(),
            staging: [0u8; ZRAM_MAX_COMPRESSED_BYTES],
            swap_slots: BTreeMap::new(),
            next_swap_slot: 1,
            next_epoch: 1,
            swap_key,
            policy: ZramPolicy::default_unbounded(),
            synced_epoch: 0,
            explicit_policy: false,
            stats: PagingEvictionStats {
                clean_file_evictions: 0,
                zero_evictions: 0,
                compressed_evictions: 0,
                swap_evictions: 0,
                file_refault_ins: 0,
                zero_fault_ins: 0,
                compressed_fault_ins: 0,
                swap_fault_ins: 0,
                first_touch_faults: 0,
                tlb_shootdowns: 0,
            },
            _simd: core::marker::PhantomData,
        }
    }

    #[inline]
    pub fn zpool_stats(&self) -> ZPoolStats {
        self.zpool.stats()
    }

    #[inline]
    pub fn zpool(&self) -> &ZPool<B> {
        &self.zpool
    }

    #[inline]
    pub fn zpool_mut(&mut self) -> &mut ZPool<B> {
        &mut self.zpool
    }

    #[inline]
    pub fn backend(&self) -> &B {
        self.zpool.backend()
    }

    #[inline]
    pub fn live_swap_extents(&self) -> usize {
        self.swap_slots.len()
    }

    pub fn set_zram_policy(&mut self, policy: ZramPolicy) {
        self.policy = policy;
        self.explicit_policy = true;
        self.zpool.set_max_bytes(policy.max_bytes);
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
        self.zpool.set_max_bytes(self.policy.max_bytes);
    }

    pub fn effective_zram_policy(&mut self) -> ZramPolicy {
        self.sync_policy_from_sysconfig();
        self.policy
    }

    pub fn swap_batch_pages(&mut self) -> usize {
        self.sync_policy_from_sysconfig();
        self.policy.swap_batch_pages.max(1)
    }

    #[inline]
    fn build_swap_nonce(slot_id: u64, epoch: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&slot_id.to_le_bytes());
        nonce[8..12].copy_from_slice(&epoch.to_le_bytes());
        nonce
    }

    #[inline]
    fn build_swap_aad(page_va: u64, slot_id: u64) -> [u8; 16] {
        let mut aad = [0u8; 16];
        aad[0..8].copy_from_slice(&page_va.to_le_bytes());
        aad[8..16].copy_from_slice(&slot_id.to_le_bytes());
        aad
    }

    pub(super) fn store_encrypted_swap(
        &mut self,
        page_va: u64,
        plain: &[u8; ZRAM_PAGE_SIZE],
    ) -> Result<SwapExtent, i64> {
        let slot_id = self.next_swap_slot;
        self.next_swap_slot = self.next_swap_slot.wrapping_add(1).max(1);
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.wrapping_add(1).max(1);

        let ptr = self
            .zpool
            .backend_mut()
            .alloc_slab(1)
            .ok_or(Errno::NoMem as i64)?;
        unsafe { S::copy_nonoverlapping(ptr, plain.as_ptr(), ZRAM_PAGE_SIZE) };

        let buf = unsafe { core::slice::from_raw_parts_mut(ptr, ZRAM_PAGE_SIZE) };
        let nonce = Self::build_swap_nonce(slot_id, epoch);
        let aad = Self::build_swap_aad(page_va, slot_id);
        let tag = chacha20_poly1305_encrypt(&self.swap_key, &nonce, &aad, buf);

        self.swap_slots.insert(
            slot_id,
            SwapSlotEntry {
                data: ptr,
                len: ZRAM_PAGE_SIZE as u32,
                epoch,
                tag,
                page_va,
            },
        );

        Ok(SwapExtent {
            slot_id,
            len: ZRAM_PAGE_SIZE as u32,
            epoch,
            tag,
        })
    }

    pub(crate) fn read_encrypted_swap(
        &self,
        page_va: u64,
        extent: SwapExtent,
        out: &mut [u8; ZRAM_PAGE_SIZE],
    ) -> Result<(), i64> {
        let Some(entry) = self.swap_slots.get(&extent.slot_id) else {
            return Err(Errno::Fault as i64);
        };
        if entry.epoch != extent.epoch
            || entry.len != extent.len
            || entry.len as usize != ZRAM_PAGE_SIZE
            || entry.page_va != page_va
            || entry.tag != extent.tag
        {
            return Err(Errno::Fault as i64);
        }
        unsafe { S::copy_nonoverlapping(out.as_mut_ptr(), entry.data, ZRAM_PAGE_SIZE) };
        let nonce = Self::build_swap_nonce(extent.slot_id, extent.epoch);
        let aad = Self::build_swap_aad(page_va, extent.slot_id);
        if !chacha20_poly1305_decrypt(&self.swap_key, &nonce, &aad, out, &extent.tag) {
            out.fill(0);
            return Err(Errno::Fault as i64);
        }
        Ok(())
    }

    pub(crate) fn free_encrypted_swap(&mut self, extent: SwapExtent) {
        if let Some(entry) = self.swap_slots.remove(&extent.slot_id) {
            unsafe { self.zpool.backend_mut().free_slab(entry.data, 1) };
        }
    }

    pub(crate) fn release_page_backing(&mut self, backing: PageBacking) {
        match backing {
            PageBacking::Compressed(ZHandle::Pool(handle)) => {
                let _ = self.zpool.free(handle);
            }
            PageBacking::EncryptedSwap(extent) => self.free_encrypted_swap(extent),
            _ => {}
        }
    }

    /// Reclaims any compressed or swap-backed resources tracked in `aspace` within `[start_va, end_va)`
    /// and unmaps the VMA range.
    pub fn unmap_and_reclaim_range<A: Arch, FA: FrameAllocator>(
        &mut self,
        aspace: &mut DemandAddressSpace,
        pt: &mut A::PageTable,
        alloc: &mut FA,
        start_va: u64,
        end_va: u64,
    ) -> usize {
        let rem_start = start_va & !(DEMAND_PAGE_SIZE - 1);
        let rem_end = end_va.saturating_add(DEMAND_PAGE_SIZE - 1) & !(DEMAND_PAGE_SIZE - 1);
        let entries: Vec<(u64, PageBacking)> = aspace
            .page_backings
            .range(rem_start..rem_end)
            .map(|(&va, &b)| (va, b))
            .collect();

        let mut shot_down = false;
        for (va, backing) in entries {
            match backing {
                PageBacking::Resident => {
                    if let Ok(pa) = pt.unmap(VirtAddr::new(va)) {
                        if !shot_down {
                            A::flush_tlb_shootdown_ipi();
                            self.stats.tlb_shootdowns += 1;
                            shot_down = true;
                        }
                        alloc.dealloc_frame(pa);
                    }
                }
                PageBacking::CleanFileBacked | PageBacking::Compressed(ZHandle::Zero) => {}
                PageBacking::Compressed(ZHandle::Pool(handle)) => {
                    let _ = self.zpool.free(handle);
                }
                PageBacking::EncryptedSwap(extent) => {
                    self.free_encrypted_swap(extent);
                }
            }
        }
        aspace.remove_range(rem_start, rem_end)
    }
}

impl<S: ZramSimdBackend, B: SlabBackend> Drop for ZramPager<S, B> {
    fn drop(&mut self) {
        let ptrs: Vec<*mut u8> = self.swap_slots.values().map(|e| e.data).collect();
        self.swap_slots.clear();
        for ptr in ptrs {
            if !ptr.is_null() {
                unsafe { self.zpool.backend_mut().free_slab(ptr, 1) };
            }
        }
    }
}
