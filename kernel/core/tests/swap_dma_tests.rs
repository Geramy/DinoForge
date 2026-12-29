//! Comprehensive integration tests for `kernel_core::mm::swap_dma` (`dinoforgeos-ae0.3`):
//! - Ephemeral per-boot 256-bit ChaCha20-Poly1305 AEAD key provenance (`HardwareSeeded` vs
//!   `SoftwareEntropy`), refusal of zero-entropy fallback, `[REDACTED]` Debug output, and
//!   explicit zeroization on shutdown (`Drop` / `shutdown_zeroize`).
//! - 64 KiB aligned batch-DMA swap slabs packing 16–64 cold compressed `ZPool` pages +
//!   uncompressed pages into 1 single 64 KiB block command, verifying ciphertext on disk.
//! - Fault-driven AEAD-verified swap-in, byte-exact decompression, and hot-neighbor prefetch
//!   (0 extra SSD commands for prefetched sibling pages).
//! - Live `ZeroCopyBlockChannel` + IOMMU + TX COW-pin + RX page-flip + `ZcIrqWakeSink` round-trip.
//! - Single-bit tamper rejection (`SwapDmaError::AuthTagMismatch`), cross-PID isolation, and
//!   unrecoverability after shutdown key zeroization.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use drv_iommu::AmdViIommu;
use drv_nvme::{NvmeZcQueueConfig, NvmeZcRxDesc, NvmeZcTxDesc, NvmeZeroCopyChannel};
use drv_virtio_blk::{
    VirtioBlkZcConfig, VirtioBlkZcRxDesc, VirtioBlkZcTxDesc, VirtioBlkZeroCopyChannel,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::swap_dma::{
    EphemeralSwapKey, MAX_PREFETCH_CACHE_ENTRIES, SWAP_MAX_PAGES_PER_SLAB, SWAP_MIN_BATCH_PAGES,
    SWAP_PAYLOAD_OFFSET, SWAP_SLAB_BYTES, SwapBatchBuilder, SwapBlockTransport, SwapDmaEngine,
    SwapDmaError, SwapEntropyQuality, SwapSlabBuffer, ZcBlkRuntimeSwapTransport,
    ZcChannelSwapTransport, ZcRuntimePump, verify_and_decrypt_slab,
};
use kernel_core::mm::zram::{
    CompressOutcome, Lz4Scratch, PortableZramSimd, ZRAM_MAX_COMPRESSED_BYTES, ZRAM_PAGE_SIZE,
    ZPool, compress_page,
};
use kernel_core::state::KernelCoherentDma;
use kernel_core::sync::SpinLock;
use kernel_core::syscall::fs::{
    init_nvme_zc_channel, init_virtio_blk_zc_channel, reset_zc_blk_runtime_for_test, zc_blk_stats,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::sec_crtp::{SecurityCapabilities, SecurityHw};
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZcBlockReadCompletion,
    ZcBlockWriteSubmission, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcRxMeta, ZcTransportMode,
    ZcTxCompleteSummary, ZcTxFlags, ZeroCopyBlockChannel, ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    Arch, CpuId, DmaCoherency, FrameAllocator, HalError, Iommu, MsiConfig, PageFlags, PageSize,
    PageTable, PhysAddr, SyscallHandler, TaskContext, TimerInfo, VirtAddr, VmRegions,
};
use runtime_abi::syscall::{PROT_R, PROT_W};
use runtime_abi::{MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MOCK_PTS: SpinLock<BTreeMap<u64, Vec<(u64, PhysAddr, PageFlags)>>> =
    SpinLock::new(BTreeMap::new());

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

#[derive(Clone, Copy)]
struct MockPt {
    id: u64,
}

impl PageTable for MockPt {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.entry(self.id).or_default();
        if tbl.iter().any(|(v, _, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.get_mut(&self.id).ok_or(HalError::NotMapped)?;
        let pos = tbl
            .iter()
            .position(|(v, _, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        MOCK_PTS
            .lock()
            .get(&self.id)?
            .iter()
            .find(|(v, _, _)| *v == page)
            .map(|(_, pa, _)| PhysAddr::new(pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(*self)
    }

    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "mock-swap-dma-arch";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        MockPt { id: 1 }
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_handler: SyscallHandler) {}
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        0x1234_5678_9ABC_DEF0
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(2)
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
}

struct MockSecHw {
    hw_rng: bool,
    seed: [u8; 32],
}

impl DriverMeta for MockSecHw {
    const NAME: &'static str = "mock-sec-hw";
    const KIND: DriverKind = DriverKind::Security;
}

impl SecurityHw for MockSecHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "MockSec",
            chip_name: "MockTPM2",
            hw_tpm2: self.hw_rng,
            amd_sev_snp: false,
            apple_sep_pac: false,
            measured_boot: self.hw_rng,
            hw_rng: self.hw_rng,
        }
    }

    fn hw_random_32(&mut self) -> [u8; 32] {
        self.seed
    }

    fn hw_derive_huk(&mut self) -> [u8; 32] {
        self.seed
    }

    fn hw_extend_pcr(&mut self, _pcr_index: u8, _digest: &[u8; 32]) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], _nonce: &[u8; 16]) -> [u8; 32] {
        *pcr_root
    }
}

/// Simulated single-command 64 KiB NVMe SGL/PRP batch device.
struct SingleCmd64kNvmeTransport {
    disk: Vec<u8>,
    sector_size: u32,
    write_commands: usize,
    read_commands: usize,
}

impl SingleCmd64kNvmeTransport {
    fn new(sectors: usize, sector_size: u32) -> Self {
        Self {
            disk: vec![0u8; sectors * (sector_size as usize)],
            sector_size,
            write_commands: 0,
            read_commands: 0,
        }
    }
}

impl<PT: PageTable, FA: FrameAllocator> SwapBlockTransport<PT, FA> for SingleCmd64kNvmeTransport {
    fn sector_size_bytes(&self) -> u32 {
        self.sector_size
    }

    fn capacity_sectors(&self) -> u64 {
        (self.disk.len() / (self.sector_size as usize)) as u64
    }

    fn write_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        _hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let byte_off = (lba_start as usize) * (self.sector_size as usize);
        let end = byte_off
            .checked_add(SWAP_SLAB_BYTES)
            .ok_or(SwapDmaError::LbaOutOfBounds)?;
        if end > self.disk.len() {
            return Err(SwapDmaError::LbaOutOfBounds);
        }
        self.disk[byte_off..end].copy_from_slice(&slab.bytes);
        self.write_commands += 1;
        Ok(1)
    }

    fn read_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        _hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let byte_off = (lba_start as usize) * (self.sector_size as usize);
        let end = byte_off
            .checked_add(SWAP_SLAB_BYTES)
            .ok_or(SwapDmaError::LbaOutOfBounds)?;
        if end > self.disk.len() {
            return Err(SwapDmaError::LbaOutOfBounds);
        }
        slab.bytes.copy_from_slice(&self.disk[byte_off..end]);
        self.read_commands += 1;
        Ok(1)
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn make_structured_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let tag = format!(
        "dinoforge.swap_dma.page_seed={:016x};segment=heap_vma_slab;\n",
        seed
    );
    let bytes = tag.as_bytes();
    let mut pos = 0usize;
    while pos < ZRAM_PAGE_SIZE {
        let take = (ZRAM_PAGE_SIZE - pos).min(bytes.len());
        page[pos..pos + take].copy_from_slice(&bytes[..take]);
        pos += take;
    }
    page
}

fn make_incompressible_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let mut rng = seed ^ 0xA1B2_C3D4_E5F6_0718;
    for chunk in page.chunks_exact_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut rng).to_le_bytes());
    }
    page
}

#[repr(align(4096))]
struct AlignedArena<const N: usize>([u8; N]);

fn setup_phys_arena(
    arena: &mut AlignedArena<{ 512 * 1024 }>,
) -> (u64, BitmapFrameAllocator, usize) {
    let hhdm = arena.0.as_mut_ptr() as u64;
    let region = MemoryRegion {
        base: ZRAM_PAGE_SIZE as u64,
        len: (arena.0.len() as u64) - (ZRAM_PAGE_SIZE as u64),
        kind: MemoryKind::Usable,
        _pad: 0,
    };
    let alloc = unsafe { BitmapFrameAllocator::init(&[region], hhdm, ZRAM_PAGE_SIZE) }
        .expect("bitmap frame allocator");
    let init_free = alloc.free_frames();
    (hhdm, alloc, init_free)
}

// --- ZeroCopyBlockChannel CRTP Mock for ZcChannelSwapTransport Test ---

#[repr(C)]
#[derive(Clone, Copy)]
struct ZcMockRxDesc {
    buf_iova: u64,
    len: u16,
    offset: u16,
    done: bool,
    csum_good: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ZcMockTxDesc {
    buf_iova: u64,
    len: u16,
    done: bool,
}

struct ZcMockHw;
impl DriverMeta for ZcMockHw {
    const NAME: &'static str = "mock-zc-swap-blk";
    const KIND: DriverKind = DriverKind::Storage;
}
impl ZeroCopyDmaHw for ZcMockHw {
    type RxDesc = ZcMockRxDesc;
    type TxDesc = ZcMockTxDesc;
    const RING_LEN: usize = 32;

    fn hw_mode(&self) -> ZcTransportMode {
        ZcTransportMode::DetachedMock
    }
    fn hw_program_rings(&mut self, _: u64, _: u64, _: u16) -> Result<(), HalError> {
        Ok(())
    }
    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        ZcMockRxDesc {
            buf_iova,
            len: 0,
            offset: 0,
            done: false,
            csum_good: true,
        }
    }
    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if desc.done {
            Some(ZcRxMeta {
                len: desc.len,
                offset: desc.offset,
                csum_good: desc.csum_good,
                end_of_packet: true,
            })
        } else {
            None
        }
    }
    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        ZcMockTxDesc {
            buf_iova,
            len,
            done: false,
        }
    }
    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }
    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {}
    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {}
    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        ZcIrqStatus {
            rx_ready: true,
            tx_done: true,
            iommu_fault: false,
            raw_cause: 0x3,
        }
    }
}

struct MockCoherentDma;
impl DmaCoherency for MockCoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

struct MockIommu {
    mappings: BTreeMap<(u32, u64), (PhysAddr, bool)>,
}
impl MockIommu {
    fn new() -> Self {
        Self {
            mappings: BTreeMap::new(),
        }
    }
}
impl Iommu for MockIommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        _len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        self.mappings.insert((domain_id, iova), (pa, writable));
        Ok(())
    }
    fn unmap_dma(&mut self, domain_id: u32, iova: u64, _len: usize) -> Result<(), HalError> {
        self.mappings.remove(&(domain_id, iova));
        Ok(())
    }
    fn flush_iotlb(&mut self, _domain_id: u32) {}
}

struct MockZcWakeSink {
    wakes: AtomicUsize,
}
impl MockZcWakeSink {
    const fn new() -> Self {
        Self {
            wakes: AtomicUsize::new(0),
        }
    }
}
impl IrqWakeSink for MockZcWakeSink {
    fn wake_rx_waiters(&self, _channel_id: usize) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_tx_waiters(&self, _channel_id: usize) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
}
impl ZcIrqWakeSink for MockZcWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(1)
    }
    fn on_zc_completion(&self, _hint: WakeTargetHint) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

struct MockZcStorage {
    inner: ZeroCopyDmaChannel<ZcMockHw, MockCoherentDma, MockIommu, 32>,
    disk: Vec<u8>,
    hhdm: u64,
    tx_cursor: usize,
    rx_cursor: usize,
    rx_head: usize,
    staged_lbas: [u64; 32],
    staged_sectors: [u16; 32],
    tx_lbas: [u64; 32],
}

impl MockZcStorage {
    fn complete_pending_dma(&mut self, count: usize) {
        let (tx_virt, rx_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let pid = self.inner.domain().owner_pid;
        let dom = self.inner.domain().domain_id;

        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(tx_virt as *mut ZcMockTxDesc, ring_len);
            let rx_ring = core::slice::from_raw_parts_mut(rx_virt as *mut ZcMockRxDesc, ring_len);

            for _ in 0..count {
                // Complete TX if active at tx_cursor
                let t_idx = self.tx_cursor;
                let td = core::ptr::read_volatile(&tx_ring[t_idx]);
                if td.len > 0 && !td.done {
                    let pa = self
                        .inner
                        .authorize_dma_access(pid, dom, td.buf_iova, td.len as usize, false)
                        .expect("IOMMU TX read auth");
                    let off = (self.tx_lbas[t_idx] as usize) * 512;
                    let src = core::slice::from_raw_parts(
                        (self.hhdm + pa.as_u64()) as *const u8,
                        td.len as usize,
                    );
                    self.disk[off..off + td.len as usize].copy_from_slice(src);
                    let mut done_td = td;
                    done_td.done = true;
                    core::ptr::write_volatile(&mut tx_ring[t_idx], done_td);
                    self.tx_cursor = (t_idx + 1) % ring_len;
                }

                // Complete RX if staged at rx_cursor
                let r_idx = self.rx_cursor;
                let rd = core::ptr::read_volatile(&rx_ring[r_idx]);
                if rd.len > 0 && !rd.done {
                    let pa = self
                        .inner
                        .authorize_dma_access(pid, dom, rd.buf_iova, rd.len as usize, true)
                        .expect("IOMMU RX write auth");
                    let off = (self.staged_lbas[r_idx] as usize) * 512;
                    let dst = core::slice::from_raw_parts_mut(
                        (self.hhdm + pa.as_u64()) as *mut u8,
                        rd.len as usize,
                    );
                    dst.copy_from_slice(&self.disk[off..off + rd.len as usize]);
                    let mut done_rd = rd;
                    done_rd.done = true;
                    core::ptr::write_volatile(&mut rx_ring[r_idx], done_rd);
                    self.rx_cursor = (r_idx + 1) % ring_len;
                }
            }
        }
    }
}

impl ZeroCopyBlockChannel for MockZcStorage {
    type IommuDev = MockIommu;
    type Error = ZcDmaError;

    fn ring_capacity(&self) -> usize {
        self.inner.ring_len()
    }
    fn sector_size_bytes(&self) -> u32 {
        512
    }
    fn capacity_sectors(&self) -> u64 {
        (self.disk.len() / 512) as u64
    }

    fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), Self::Error> {
        self.staged_lbas[slot_idx] = lba;
        self.staged_sectors[slot_idx] = sector_count;
        let (_, rx_virt) = self.inner.ring_virts();
        unsafe {
            let rx_ring =
                core::slice::from_raw_parts_mut(rx_virt as *mut ZcMockRxDesc, self.inner.ring_len());
            core::ptr::write_volatile(
                &mut rx_ring[slot_idx],
                ZcMockRxDesc {
                    buf_iova: self.inner.rx_slot_iova(slot_idx),
                    len: sector_count * 512,
                    offset: 0,
                    done: false,
                    csum_good: true,
                },
            );
        }
        Ok(())
    }

    fn complete_read_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        _expected_crc32c: Option<u32>,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<Option<ZcBlockReadCompletion>, Self::Error> {
        let head = self.rx_head;
        let Some(dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?
        else {
            return Ok(None);
        };
        self.rx_head = (head + 1) % self.inner.ring_len();
        let slice = unsafe {
            core::slice::from_raw_parts(
                (hhdm_offset + dma.phys_addr.as_u64()) as *const u8,
                dma.len as usize,
            )
        };
        Ok(Some(ZcBlockReadCompletion {
            dma,
            lba: self.staged_lbas[head],
            sector_count: self.staged_sectors[head],
            crc32c: crc_fn(slice),
            hw_crc_used: false,
        }))
    }

    fn submit_write_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        lba: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcBlockWriteSubmission, Self::Error> {
        let sub = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_va,
            offset,
            len,
            ZcTxFlags::default(),
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;
        self.tx_lbas[sub.slot_idx] = lba;
        let slice = unsafe {
            core::slice::from_raw_parts((hhdm_offset + sub.pinned_pa.as_u64()) as *const u8, len)
        };
        Ok(ZcBlockWriteSubmission {
            dma: sub,
            lba,
            sector_count: (len / 512) as u16,
            crc32c: crc_fn(slice),
        })
    }

    fn reclaim_write_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcTxCompleteSummary, Self::Error> {
        self.inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)
    }

    fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        self.inner.on_irq_targeted(wake, channel_id)
    }
}

#[test]
fn ephemeral_key_provenance_honest_refuses_zero_entropy_and_zeroizes() {
    let mut hw_true = MockSecHw {
        hw_rng: true,
        seed: [0xA5; 32],
    };
    let mut key_hw = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw_true, 1).unwrap();
    assert_eq!(key_hw.quality(), SwapEntropyQuality::HardwareSeeded);
    assert!(key_hw.is_active());
    assert!(!key_hw.is_zeroized());
    let dbg = format!("{:?}", key_hw);
    assert!(dbg.contains("[REDACTED]"));

    let mut hw_false = MockSecHw {
        hw_rng: false,
        seed: [0x5A; 32],
    };
    let key_sw = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw_false, 2).unwrap();
    assert_eq!(key_sw.quality(), SwapEntropyQuality::SoftwareEntropy);
    assert!(key_sw.is_active());

    // All-zero entropy must fail honestly rather than falling back to a weak constant key.
    let mut hw_broken = MockSecHw {
        hw_rng: true,
        seed: [0u8; 32],
    };
    assert_eq!(
        EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw_broken, 3).unwrap_err(),
        SwapDmaError::EntropyUnavailable
    );

    // Explicit zeroization clears key bytes and rejects any subsequent sealing.
    key_hw.zeroize();
    assert!(key_hw.is_zeroized());
    assert!(!key_hw.is_active());

    let mut builder = SwapBatchBuilder::new();
    builder
        .push_compressed_page(1, 0x1000_0000, PROT_R | PROT_W, &[1u8; 64])
        .unwrap();
    assert_eq!(
        builder.seal_encrypted(&key_hw, 1, 0, 1, 512),
        Err(SwapDmaError::KeyZeroized)
    );
}

#[test]
fn batch_64k_single_command_swap_out_reclaim_fault_in_and_prefetch() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, _init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 100 };

    let mut hw = MockSecHw {
        hw_rng: true,
        seed: [0x3C; 32],
    };
    let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();
    let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 128, 4096).unwrap();
    let mut transport = SingleCmd64kNvmeTransport::new(4096, 512);

    let mut zpool = ZPool::new();
    let mut scratch = Lz4Scratch::new();
    let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];

    let mut builder = SwapBatchBuilder::new();
    assert_eq!((builder.buffer().bytes.as_ptr() as usize) % 4096, 0);

    // Pack 24 compressed ZPool pages + 2 incompressible 4 KiB pages into 1 single 64 KiB batch!
    let mut expected_pages: Vec<(u64, [u8; ZRAM_PAGE_SIZE])> = Vec::new();
    for i in 0..24u64 {
        let va = 0x0040_0000 + i * (ZRAM_PAGE_SIZE as u64);
        let page = make_structured_page(i + 1);
        let CompressOutcome::Compressed(len) =
            compress_page::<PortableZramSimd>(&page, &mut comp_buf, &mut scratch)
        else {
            panic!("expected structured page {} to compress", i);
        };
        let handle = zpool.store(&comp_buf[..len]).unwrap();
        let slice = zpool.get_slice(handle).unwrap();
        builder
            .push_compressed_page(77, va, PROT_R | PROT_W, slice)
            .unwrap();
        zpool.free(handle).unwrap();
        expected_pages.push((va, page));
    }
    for j in 0..2u64 {
        let va = 0x0050_0000 + j * (ZRAM_PAGE_SIZE as u64);
        let page = make_incompressible_page(j + 10);
        builder
            .push_uncompressed_page(77, va, PROT_R, &page)
            .unwrap();
        expected_pages.push((va, page));
    }
    assert!(builder.entry_count() >= SWAP_MIN_BATCH_PAGES);
    assert_eq!(builder.entry_count(), 26);

    let meta = engine
        .flush_batch_64k(
            &mut builder,
            &mut transport,
            77,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7000_0000,
        )
        .unwrap();
    assert_eq!(meta.entry_count, 26);
    assert_eq!(transport.write_commands, 1, "entire 64 KiB slab must flush in 1 NVMe command");
    assert_eq!(engine.stats().dma_write_commands, 1);
    assert_eq!(engine.live_slab_count(), 1);
    assert_eq!(engine.live_swapped_pages(), 26);
    assert_eq!(zpool.stats().live_objects, 0);

    // Verify ciphertext on disk contains NO plaintext marker!
    let disk_off = (meta.lba_start as usize) * 512;
    let on_disk_payload =
        &transport.disk[disk_off + SWAP_PAYLOAD_OFFSET..disk_off + SWAP_SLAB_BYTES];
    assert!(
        !on_disk_payload
            .windows(16)
            .any(|w| w == b"dinoforge.swap_d"),
        "ciphertext on disk must not contain plaintext!"
    );

    // Fault in page 0 with hot-neighbor prefetch = 4 (1 NVMe command -> 4 neighbors staged).
    let mut out = [0u8; ZRAM_PAGE_SIZE];
    let res0 = engine
        .swap_in_page(
            &mut transport,
            77,
            expected_pages[0].0,
            &mut out,
            4,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7000_0000,
        )
        .unwrap();
    assert_eq!(res0.dma_read_commands, 1);
    assert!(!res0.served_from_prefetch);
    assert_eq!(res0.prefetched_neighbors, 4);
    assert_eq!(out, expected_pages[0].1);

    // Next 4 faults hit hot-neighbor prefetch cache with 0 NVMe commands!
    for idx in 1..=4usize {
        let res = engine
            .swap_in_page(
                &mut transport,
                77,
                expected_pages[idx].0,
                &mut out,
                4,
                &mut pt,
                &mut alloc,
                hhdm,
                0x7000_0000,
            )
            .unwrap();
        assert!(res.served_from_prefetch);
        assert_eq!(res.dma_read_commands, 0);
        assert_eq!(out, expected_pages[idx].1);
    }
    assert_eq!(engine.stats().prefetch_hits, 4);

    // Swap in remaining 21 pages and verify bit-exact data + slab reclamation.
    for (va, expected) in &expected_pages[5..] {
        let res = engine
            .swap_in_page(
                &mut transport,
                77,
                *va,
                &mut out,
                0,
                &mut pt,
                &mut alloc,
                hhdm,
                0x7000_0000,
            )
            .unwrap();
        assert_eq!(res.page_va, *va);
        assert_eq!(&out, expected);
    }
    assert_eq!(engine.live_swapped_pages(), 0);
    assert_eq!(engine.live_slab_count(), 0);
    assert_eq!(engine.stats().slabs_reclaimed, 1);
}

#[test]
fn zero_copy_block_channel_adapter_tx_cow_pin_and_rx_page_flip_roundtrip() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, _init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 200 };

    let mut iommu = MockIommu::new();
    let domain = IovaDomainConfig {
        domain_id: 9,
        owner_pid: 55,
        iova_base: 0x1000_0000,
        iova_window_bytes: 128 * (ZC_PAGE_SIZE as u64),
        backend: IommuBackendKind::DetachedMock,
    };
    let dma_ch = ZeroCopyDmaChannel::<ZcMockHw, MockCoherentDma, MockIommu, 32>::init(
        ZcMockHw,
        domain,
        hhdm,
        &mut alloc,
        &mut iommu,
        16,
    )
    .unwrap();
    let free_after_chan_init = alloc.free_frames();

    let mock_blk = MockZcStorage {
        inner: dma_ch,
        disk: vec![0u8; 2048 * 512],
        hhdm,
        tx_cursor: 0,
        rx_cursor: 0,
        rx_head: 0,
        staged_lbas: [0; 32],
        staged_sectors: [0; 32],
        tx_lbas: [0; 32],
    };
    let wake_sink = MockZcWakeSink::new();
    let mut transport =
        ZcChannelSwapTransport::new(mock_blk, iommu, wake_sink, 0, |ch: &mut MockZcStorage, n| {
            ch.complete_pending_dma(n);
        });

    let mut hw = MockSecHw {
        hw_rng: true,
        seed: [0x91; 32],
    };
    let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();
    let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 0, 2048).unwrap();

    let mut builder = SwapBatchBuilder::new();
    let mut scratch = Lz4Scratch::new();
    let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
    let mut expected: Vec<(u64, [u8; ZRAM_PAGE_SIZE])> = Vec::new();

    for i in 0..18u64 {
        let va = 0x0080_0000 + i * (ZRAM_PAGE_SIZE as u64);
        let page = make_structured_page(0x800 + i);
        let CompressOutcome::Compressed(len) =
            compress_page::<PortableZramSimd>(&page, &mut comp_buf, &mut scratch)
        else {
            panic!("expected compressible page");
        };
        builder
            .push_compressed_page(55, va, PROT_R | PROT_W, &comp_buf[..len])
            .unwrap();
        expected.push((va, page));
    }

    let meta = engine
        .flush_batch_64k(
            &mut builder,
            &mut transport,
            55,
            &mut pt,
            &mut alloc,
            hhdm,
            0x6000_0000,
        )
        .unwrap();
    assert_eq!(meta.entry_count, 18);
    assert_eq!(alloc.free_frames(), free_after_chan_init);

    let mut out = [0u8; ZRAM_PAGE_SIZE];
    for (i, (va, exp)) in expected.iter().enumerate() {
        let res = engine
            .swap_in_page(
                &mut transport,
                55,
                *va,
                &mut out,
                if i == 0 { 8 } else { 0 },
                &mut pt,
                &mut alloc,
                hhdm,
                0x6000_0000,
            )
            .unwrap();
        assert_eq!(&out, exp);
        if i == 0 {
            assert_eq!(res.prefetched_neighbors, 8);
        }
    }

    // All 16 pages originally in rx_pool were consumed for RX page-flip and returned to `alloc`
    // upon swap-in completion: total conserved frames = free_after_chan_init + initial_pool (16).
    assert_eq!(
        alloc.free_frames() + transport.channel.inner.rx_pool_len(),
        free_after_chan_init + 16
    );
    assert!(transport.wake_sink.wakes.load(Ordering::Relaxed) >= 2);
    assert_eq!(engine.live_swapped_pages(), 0);
    assert_eq!(engine.live_slab_count(), 0);
}

#[test]
fn single_bit_tamper_rejected_with_auth_tag_mismatch_and_shutdown_zeroize() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, _init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 300 };

    let mut hw = MockSecHw {
        hw_rng: true,
        seed: [0x77; 32],
    };
    let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();
    let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 0, 2048).unwrap();
    let mut transport = SingleCmd64kNvmeTransport::new(2048, 512);

    let mut builder = SwapBatchBuilder::new();
    let mut scratch = Lz4Scratch::new();
    let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
    for i in 0..16u64 {
        let page = make_structured_page(i + 500);
        let CompressOutcome::Compressed(len) =
            compress_page::<PortableZramSimd>(&page, &mut comp_buf, &mut scratch)
        else {
            panic!("expected compression");
        };
        let pid = if i < 8 { 10 } else { 20 };
        builder
            .push_compressed_page(pid, 0x0100_0000 + i * 4096, PROT_R | PROT_W, &comp_buf[..len])
            .unwrap();
    }

    let meta = engine
        .flush_batch_64k(
            &mut builder,
            &mut transport,
            10,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        )
        .unwrap();

    // Cross-PID access denied / not found
    let mut out = [0u8; ZRAM_PAGE_SIZE];
    assert_eq!(
        engine.swap_in_page(
            &mut transport,
            20,
            0x0100_0000,
            &mut out,
            0,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        ),
        Err(SwapDmaError::PageNotFound)
    );

    // 1. Single-bit flip in encrypted payload on disk -> AuthTagMismatch!
    let disk_off = (meta.lba_start as usize) * 512;
    let payload_byte_idx = disk_off + SWAP_PAYLOAD_OFFSET + 17;
    transport.disk[payload_byte_idx] ^= 0x01;
    out.fill(0xCC);
    assert_eq!(
        engine.swap_in_page(
            &mut transport,
            10,
            0x0100_0000,
            &mut out,
            4,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        ),
        Err(SwapDmaError::AuthTagMismatch)
    );
    assert!(out.iter().all(|&b| b == 0xCC), "forged bytes must never reach caller buffer");
    transport.disk[payload_byte_idx] ^= 0x01;

    // 2. Single-bit flip in Poly1305 AEAD tag -> AuthTagMismatch!
    let tag_byte_idx = disk_off + 52;
    transport.disk[tag_byte_idx] ^= 0x80;
    assert_eq!(
        engine.swap_in_page(
            &mut transport,
            10,
            0x0100_0000,
            &mut out,
            4,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        ),
        Err(SwapDmaError::AuthTagMismatch)
    );
    transport.disk[tag_byte_idx] ^= 0x80;
    assert_eq!(engine.stats().aead_tamper_rejections, 2);

    // Verify direct verify_and_decrypt_slab passes on untampered disk image, then populate prefetch.
    let mut slab_copy = SwapSlabBuffer::new_boxed();
    slab_copy
        .bytes
        .copy_from_slice(&transport.disk[disk_off..disk_off + SWAP_SLAB_BYTES]);
    assert!(
        verify_and_decrypt_slab(engine.key(), &mut slab_copy, meta.slab_id, meta.lba_start, meta.epoch)
            .is_ok()
    );

    let res = engine
        .swap_in_page(
            &mut transport,
            10,
            0x0100_0000,
            &mut out,
            4,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        )
        .unwrap();
    assert_eq!(res.prefetched_neighbors, 4);
    assert_eq!(engine.prefetch_cache_len(), 4);

    // Explicit shutdown zeroization wipes key and prefetch cache, making swap-in unrecoverable.
    engine.shutdown_zeroize();
    assert!(engine.key().is_zeroized());
    assert!(engine.stats().key_zeroized);
    assert_eq!(engine.prefetch_cache_len(), 0);
    assert_eq!(
        engine.swap_in_page(
            &mut transport,
            10,
            0x0100_1000,
            &mut out,
            0,
            &mut pt,
            &mut alloc,
            hhdm,
            0x7100_0000,
        ),
        Err(SwapDmaError::KeyZeroized)
    );
}

struct TestZcRuntimePump {
    disk: Vec<u8>,
    hhdm: u64,
    tx_cursor: usize,
    rx_cursor: usize,
}

impl TestZcRuntimePump {
    fn new(sectors: usize, hhdm: u64) -> Self {
        Self {
            disk: vec![0u8; sectors * 512],
            hhdm,
            tx_cursor: 0,
            rx_cursor: 0,
        }
    }
}

impl ZcRuntimePump for TestZcRuntimePump {
    fn pump_nvme(
        &mut self,
        ch: &mut NvmeZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        batch_pages: usize,
    ) {
        let (tx_virt, rx_virt) = ch.inner.ring_virts();
        let ring_len = ch.inner.ring_len();
        let dom = ch.inner.domain().domain_id;
        let pid = ch.inner.domain().owner_pid;

        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(tx_virt as *mut NvmeZcTxDesc, ring_len);
            let rx_ring = core::slice::from_raw_parts_mut(rx_virt as *mut NvmeZcRxDesc, ring_len);
            for _ in 0..batch_pages {
                let ti = self.tx_cursor;
                let td = core::ptr::read_volatile(&tx_ring[ti]);
                if td.cmd.prp1 != 0 && !td.done {
                    let pa = ch
                        .authorize_dma_access(pid, dom, td.cmd.prp1, ZC_PAGE_SIZE, false)
                        .expect("NVMe TX IOMMU auth");
                    let lba = ((td.cmd.cdw11 as u64) << 32) | (td.cmd.cdw10 as u64);
                    let off = (lba as usize) * 512;
                    let src = core::slice::from_raw_parts(
                        (self.hhdm + pa.as_u64()) as *const u8,
                        ZC_PAGE_SIZE,
                    );
                    self.disk[off..off + ZC_PAGE_SIZE].copy_from_slice(src);
                    let mut done_td = td;
                    done_td.done = true;
                    core::ptr::write_volatile(&mut tx_ring[ti], done_td);
                    self.tx_cursor = (ti + 1) % ring_len;
                }

                let ri = self.rx_cursor;
                let rd = core::ptr::read_volatile(&rx_ring[ri]);
                if rd.len > 0 && !rd.done {
                    let pa = ch
                        .authorize_dma_access(pid, dom, rd.cmd.prp1, rd.len as usize, true)
                        .expect("NVMe RX IOMMU auth");
                    let lba = ((rd.cmd.cdw11 as u64) << 32) | (rd.cmd.cdw10 as u64);
                    let off = (lba as usize) * 512;
                    let dst = core::slice::from_raw_parts_mut(
                        (self.hhdm + pa.as_u64()) as *mut u8,
                        rd.len as usize,
                    );
                    dst.copy_from_slice(&self.disk[off..off + rd.len as usize]);
                    let mut done_rd = rd;
                    done_rd.done = true;
                    done_rd.csum_good = true;
                    core::ptr::write_volatile(&mut rx_ring[ri], done_rd);
                    self.rx_cursor = (ri + 1) % ring_len;
                }
            }
        }
        ch.inner.hw.set_pending_irq(ZcIrqStatus {
            rx_ready: true,
            tx_done: true,
            iommu_fault: false,
            raw_cause: 1,
        });
    }

    fn pump_virtio(
        &mut self,
        ch: &mut VirtioBlkZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        batch_pages: usize,
    ) {
        let (tx_virt, rx_virt) = ch.inner.ring_virts();
        let ring_len = ch.inner.ring_len();
        let dom = ch.inner.domain().domain_id;
        let pid = ch.inner.domain().owner_pid;

        unsafe {
            let tx_ring =
                core::slice::from_raw_parts_mut(tx_virt as *mut VirtioBlkZcTxDesc, ring_len);
            let rx_ring =
                core::slice::from_raw_parts_mut(rx_virt as *mut VirtioBlkZcRxDesc, ring_len);
            for _ in 0..batch_pages {
                let ti = self.tx_cursor;
                let td = core::ptr::read_volatile(&tx_ring[ti]);
                if td.len > 0 && !td.done {
                    let pa = ch
                        .authorize_dma_access(pid, dom, td.buf_iova, td.len as usize, false)
                        .expect("VirtIO TX IOMMU auth");
                    let off = (td.lba as usize) * 512;
                    let src = core::slice::from_raw_parts(
                        (self.hhdm + pa.as_u64()) as *const u8,
                        td.len as usize,
                    );
                    self.disk[off..off + td.len as usize].copy_from_slice(src);
                    let mut done_td = td;
                    done_td.status = 0;
                    done_td.done = true;
                    core::ptr::write_volatile(&mut tx_ring[ti], done_td);
                    self.tx_cursor = (ti + 1) % ring_len;
                }

                let ri = self.rx_cursor;
                let rd = core::ptr::read_volatile(&rx_ring[ri]);
                if rd.len > 0 && !rd.done {
                    let pa = ch
                        .authorize_dma_access(pid, dom, rd.buf_iova, rd.len as usize, true)
                        .expect("VirtIO RX IOMMU auth");
                    let off = (rd.lba as usize) * 512;
                    let dst = core::slice::from_raw_parts_mut(
                        (self.hhdm + pa.as_u64()) as *mut u8,
                        rd.len as usize,
                    );
                    dst.copy_from_slice(&self.disk[off..off + rd.len as usize]);
                    let mut done_rd = rd;
                    done_rd.status = 0;
                    done_rd.done = true;
                    core::ptr::write_volatile(&mut rx_ring[ri], done_rd);
                    self.rx_cursor = (ri + 1) % ring_len;
                }
            }
        }
        ch.inner.hw.set_pending_irq(ZcIrqStatus {
            rx_ready: true,
            tx_done: true,
            iommu_fault: false,
            raw_cause: 1,
        });
    }
}

#[test]
fn zc_blk_runtime_virtio_blk_and_nvme_64k_swap_roundtrip_and_tamper() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    for use_nvme in [false, true] {
        reset_zc_blk_runtime_for_test();
        let arena_layout = core::alloc::Layout::from_size_align(1024 * 1024, 4096).unwrap();
        let arena_ptr = unsafe { alloc::alloc::alloc_zeroed(arena_layout) };
        assert!(!arena_ptr.is_null());
        let mut arena = unsafe { alloc::boxed::Box::from_raw(arena_ptr as *mut AlignedArena<{ 1024 * 1024 }>) };
        let hhdm = arena.0.as_mut_ptr() as u64;
        let region = MemoryRegion {
            base: ZRAM_PAGE_SIZE as u64,
            len: (arena.0.len() as u64) - (ZRAM_PAGE_SIZE as u64),
            kind: MemoryKind::Usable,
            _pad: 0,
        };
        let mut alloc = unsafe { BitmapFrameAllocator::init(&[region], hhdm, ZRAM_PAGE_SIZE) }
            .expect("bitmap frame allocator");
        let mut pt = MockPt {
            id: if use_nvme { 401 } else { 402 },
        };

        let domain = IovaDomainConfig {
            domain_id: 1,
            owner_pid: 0,
            iova_base: 0x2000_0000,
            iova_window_bytes: 64 * (ZC_PAGE_SIZE as u64),
            backend: IommuBackendKind::AmdVi,
        };
        if use_nvme {
            init_nvme_zc_channel(
                NvmeZcQueueConfig::detached(1, 0, 2048),
                domain,
                hhdm,
                &mut alloc,
                true,
                false,
            )
            .unwrap();
        } else {
            init_virtio_blk_zc_channel(
                VirtioBlkZcConfig::detached(2048, false),
                None,
                None,
                domain,
                hhdm,
                &mut alloc,
                true,
                false,
            )
            .unwrap();
        }

        let mut transport = ZcBlkRuntimeSwapTransport::new(TestZcRuntimePump::new(2048, hhdm));
        let mut hw = MockSecHw {
            hw_rng: true,
            seed: [0x6B; 32],
        };
        let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();
        let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 64, 1984).unwrap();

        let mut builder = SwapBatchBuilder::new();
        let mut scratch = Lz4Scratch::new();
        let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
        let mut expected: Vec<(u64, [u8; ZRAM_PAGE_SIZE])> = Vec::new();
        for i in 0..20u64 {
            let va = 0x0200_0000 + i * (ZRAM_PAGE_SIZE as u64);
            let page = make_structured_page(0x900 + i);
            let CompressOutcome::Compressed(len) =
                compress_page::<PortableZramSimd>(&page, &mut comp_buf, &mut scratch)
            else {
                panic!("expected compression");
            };
            builder
                .push_compressed_page(88, va, PROT_R | PROT_W, &comp_buf[..len])
                .unwrap();
            expected.push((va, page));
        }

        let meta = engine
            .flush_batch_64k(
                &mut builder,
                &mut transport,
                88,
                &mut pt,
                &mut alloc,
                hhdm,
                0x8000_0000,
            )
            .unwrap();
        assert_eq!(meta.entry_count, 20);
        assert_eq!(engine.live_swapped_pages(), 20);

        // Tamper 1 bit on SSD -> must fail with AuthTagMismatch and keep caller buffer untouched!
        let disk_off = (meta.lba_start as usize) * 512;
        transport.pump.disk[disk_off + SWAP_PAYLOAD_OFFSET + 3] ^= 0x04;
        let mut out = [0xAAu8; ZRAM_PAGE_SIZE];
        assert_eq!(
            engine.swap_in_page(
                &mut transport,
                88,
                expected[0].0,
                &mut out,
                4,
                &mut pt,
                &mut alloc,
                hhdm,
                0x8000_0000,
            ),
            Err(SwapDmaError::AuthTagMismatch)
        );
        assert!(out.iter().all(|&b| b == 0xAA));
        transport.pump.disk[disk_off + SWAP_PAYLOAD_OFFSET + 3] ^= 0x04;

        // Recover all 20 pages bit-exactly via ZC_BLK_RUNTIME + hot-neighbor prefetch.
        for (i, (va, exp)) in expected.iter().enumerate() {
            let res = engine
                .swap_in_page(
                    &mut transport,
                    88,
                    *va,
                    &mut out,
                    if i == 0 { 6 } else { 0 },
                    &mut pt,
                    &mut alloc,
                    hhdm,
                    0x8000_0000,
                )
                .unwrap();
            assert_eq!(&out, exp);
            if i == 0 {
                assert_eq!(res.prefetched_neighbors, 6);
            }
        }
        assert_eq!(engine.live_swapped_pages(), 0);
        assert_eq!(engine.live_slab_count(), 0);
        let _ = zc_blk_stats();
        reset_zc_blk_runtime_for_test();
    }
}

#[test]
fn prefetch_cache_fifo_eviction_stays_bounded_and_reuses_persistent_buffers() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, _init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 109 };
    let mut transport = SingleCmd64kNvmeTransport::new(8192, 512);
    let mut hw = MockSecHw {
        hw_rng: true,
        seed: [0x93; 32],
    };
    let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();
    let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 0, 8192).unwrap();

    let slabs = 22usize;
    let per_slab = 60usize;
    let total_pages = slabs * per_slab;
    assert!(total_pages > MAX_PREFETCH_CACHE_ENTRIES + 200);

    let mut scratch = Lz4Scratch::new();
    let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
    let mut pages: Vec<(u64, [u8; ZRAM_PAGE_SIZE])> = Vec::with_capacity(total_pages);

    for s in 0..slabs {
        let mut batch = engine.take_tx_batch();
        for p in 0..per_slab {
            let idx = (s * per_slab + p) as u64;
            let va = 0x1000_0000 + idx * (ZRAM_PAGE_SIZE as u64);
            let page = make_structured_page(0x3000 + idx);
            let CompressOutcome::Compressed(len) =
                compress_page::<PortableZramSimd>(&page, &mut comp_buf, &mut scratch)
            else {
                panic!("expected compression");
            };
            batch
                .push_compressed_page(77, va, PROT_R | PROT_W, &comp_buf[..len])
                .unwrap();
            pages.push((va, page));
        }
        let flush_res = engine.flush_batch_64k(
            &mut batch,
            &mut transport,
            77,
            &mut pt,
            &mut alloc,
            hhdm,
            0x9000_0000,
        );
        engine.return_tx_batch(batch);
        flush_res.unwrap();
    }
    assert_eq!(engine.live_swapped_pages(), total_pages);

    let mut out = [0u8; ZRAM_PAGE_SIZE];
    // Fault page 0 of every slab with full neighbor prefetching: prefetch cache hits
    // MAX_PREFETCH_CACHE_ENTRIES (1024), evicts older slab 0 entries FIFO without freezing,
    // and keeps the newest slab's neighbors hot.
    for s in 0..slabs {
        let (va, exp) = &pages[s * per_slab];
        let res = engine
            .swap_in_page(
                &mut transport,
                77,
                *va,
                &mut out,
                SWAP_MAX_PAGES_PER_SLAB,
                &mut pt,
                &mut alloc,
                hhdm,
                0x9000_0000,
            )
            .unwrap();
        assert_eq!(&out, exp);
        assert!(!res.served_from_prefetch);
        assert_eq!(res.prefetched_neighbors, per_slab - 1);
        assert!(engine.prefetch_cache_len() <= MAX_PREFETCH_CACHE_ENTRIES);
    }
    assert_eq!(engine.prefetch_cache_len(), MAX_PREFETCH_CACHE_ENTRIES);

    // Neighbor 1 of the LAST slab must be served directly from the rotated prefetch cache
    // with 0 SSD reads (confirming cache did not freeze at cap!).
    let last_neighbor_idx = (slabs - 1) * per_slab + 1;
    let res_hot = engine
        .swap_in_page(
            &mut transport,
            77,
            pages[last_neighbor_idx].0,
            &mut out,
            SWAP_MAX_PAGES_PER_SLAB,
            &mut pt,
            &mut alloc,
            hhdm,
            0x9000_0000,
        )
        .unwrap();
    assert_eq!(&out, &pages[last_neighbor_idx].1);
    assert!(res_hot.served_from_prefetch);
    assert_eq!(res_hot.dma_read_commands, 0);

    // Every remaining page recovers bit-exactly.
    for (idx, (va, exp)) in pages.iter().enumerate() {
        if idx % per_slab == 0 || idx == last_neighbor_idx {
            continue;
        }
        engine
            .swap_in_page(
                &mut transport,
                77,
                *va,
                &mut out,
                SWAP_MAX_PAGES_PER_SLAB,
                &mut pt,
                &mut alloc,
                hhdm,
                0x9000_0000,
            )
            .unwrap();
        assert_eq!(&out, exp, "mismatch at page {idx}");
        assert!(engine.prefetch_cache_len() <= MAX_PREFETCH_CACHE_ENTRIES);
    }
    assert_eq!(engine.live_swapped_pages(), 0);
    assert_eq!(engine.live_slab_count(), 0);
}

#[test]
fn retired_swap_slab_lba_recycling_and_reswap_same_page_evicts_prefetch() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, _init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 901 };
    let mut hw = MockSecHw {
        hw_rng: true,
        seed: [0x5A; 32],
    };
    let key = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 1).unwrap();

    // Capacity fits exactly ONE 64 KiB slab (128 sectors of 512B).
    let slab_sectors = (SWAP_SLAB_BYTES / 512) as u64;
    let mut transport = SingleCmd64kNvmeTransport::new(slab_sectors as usize, 512);
    let mut engine = SwapDmaEngine::<PortableZramSimd>::new(key, 0, slab_sectors).unwrap();

    let mut scratch = Lz4Scratch::new();
    let mut comp_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
    let page_v1 = make_structured_page(0x111);
    let page_neighbor = make_structured_page(0x222);

    let CompressOutcome::Compressed(l1) =
        compress_page::<PortableZramSimd>(&page_v1, &mut comp_buf, &mut scratch)
    else {
        panic!("expected compression");
    };
    let mut batch = engine.take_tx_batch();
    batch
        .push_compressed_page(7, 0x1000, PROT_R | PROT_W, &comp_buf[..l1])
        .unwrap();
    let CompressOutcome::Compressed(l2) =
        compress_page::<PortableZramSimd>(&page_neighbor, &mut comp_buf, &mut scratch)
    else {
        panic!("expected compression");
    };
    batch
        .push_compressed_page(7, 0x2000, PROT_R | PROT_W, &comp_buf[..l2])
        .unwrap();
    let meta1 = engine
        .flush_batch_64k(&mut batch, &mut transport, 7, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    engine.return_tx_batch(batch);
    assert_eq!(meta1.lba_start, 0);

    // Fault VA 0x1000 with prefetch_neighbors=1 -> caches VA 0x2000 in prefetch_cache!
    let mut out = [0u8; ZRAM_PAGE_SIZE];
    let res1 = engine
        .swap_in_page(&mut transport, 7, 0x1000, &mut out, 1, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    assert_eq!(&out, &page_v1);
    assert_eq!(res1.prefetched_neighbors, 1);
    assert_eq!(engine.prefetch_cache_len(), 1);

    // Fault VA 0x2000 -> served from prefetch cache, retiring slab 1 cleanly (free LBA 0).
    let res2 = engine
        .swap_in_page(&mut transport, 7, 0x2000, &mut out, 0, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    assert!(res2.served_from_prefetch);
    assert_eq!(&out, &page_neighbor);
    assert_eq!(engine.live_slab_count(), 0);
    assert_eq!(engine.stats().slabs_reclaimed, 1);

    // Flush slab 2 on the same single-slab disk -> MUST recycle LBA 0 instead of LbaOutOfBounds!
    let page_v2_a = make_structured_page(0x333);
    let page_v2_b = make_structured_page(0x444);
    let mut batch2 = engine.take_tx_batch();
    let CompressOutcome::Compressed(la) =
        compress_page::<PortableZramSimd>(&page_v2_a, &mut comp_buf, &mut scratch)
    else {
        panic!("expected compression");
    };
    batch2
        .push_compressed_page(7, 0x1000, PROT_R | PROT_W, &comp_buf[..la])
        .unwrap();
    let CompressOutcome::Compressed(lb) =
        compress_page::<PortableZramSimd>(&page_v2_b, &mut comp_buf, &mut scratch)
    else {
        panic!("expected compression");
    };
    batch2
        .push_compressed_page(7, 0x2000, PROT_R | PROT_W, &comp_buf[..lb])
        .unwrap();
    let meta2 = engine
        .flush_batch_64k(&mut batch2, &mut transport, 7, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    engine.return_tx_batch(batch2);
    assert_eq!(meta2.lba_start, 0);

    // Test re-swap while prefetch_cache STILL holds stale entry for (7, 0x2000):
    let mut transport2 = SingleCmd64kNvmeTransport::new((slab_sectors * 2) as usize, 512);
    let key2 = EphemeralSwapKey::from_security_hw::<MockArch, _>(&mut hw, 2).unwrap();
    let mut engine2 = SwapDmaEngine::<PortableZramSimd>::new(key2, 0, slab_sectors * 2).unwrap();
    let mut b1 = engine2.take_tx_batch();
    b1.push_compressed_page(7, 0x1000, PROT_R | PROT_W, &comp_buf[..la])
        .unwrap();
    b1.push_compressed_page(7, 0x2000, PROT_R | PROT_W, &comp_buf[..lb])
        .unwrap();
    engine2
        .flush_batch_64k(&mut b1, &mut transport2, 7, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    engine2.return_tx_batch(b1);

    let r = engine2
        .swap_in_page(&mut transport2, 7, 0x1000, &mut out, 1, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    assert_eq!(r.prefetched_neighbors, 1);
    assert_eq!(engine2.prefetch_cache_len(), 1);

    let page_v3 = make_structured_page(0x555);
    let CompressOutcome::Compressed(l3) =
        compress_page::<PortableZramSimd>(&page_v3, &mut comp_buf, &mut scratch)
    else {
        panic!("expected compression");
    };
    let mut b2 = engine2.take_tx_batch();
    b2.push_compressed_page(7, 0x2000, PROT_R | PROT_W, &comp_buf[..l3])
        .unwrap();
    engine2
        .flush_batch_64k(&mut b2, &mut transport2, 7, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    engine2.return_tx_batch(b2);

    // Old prefetch entry MUST have been invalidated and slab 1 reclaimed; swap_in reads fresh page_v3!
    assert_eq!(engine2.prefetch_cache_len(), 0);
    assert_eq!(engine2.live_slab_count(), 1);
    assert_eq!(engine2.stats().slabs_reclaimed, 1);
    let r_fresh = engine2
        .swap_in_page(&mut transport2, 7, 0x2000, &mut out, 0, &mut pt, &mut alloc, hhdm, 0x9000_0000)
        .unwrap();
    assert!(!r_fresh.served_from_prefetch);
    assert_eq!(&out, &page_v3);
}
