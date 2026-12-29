use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};

use drv_nvme::NvmeDevice;
use drv_sec_tpm2::ChaChaShaCsprng;
use kernel_driver_kit::sec_crtp::SecurityHw;
use kernel_hal::{Arch, FrameAllocator, PageTable};

use crate::mm::swap_dma::{
    SWAP_SLAB_BYTES, SwapBlockTransport, SwapDmaError, SwapEntropyQuality, SwapEntropySource,
    SwapSlabBuffer,
};
use crate::state::{KernelCoherentDma, SECURITY_ENGINE};

pub(crate) const LIVE_SWAP_BASE_LBA: u64 = 2048;
pub(crate) const LIVE_ZC_SLAB_STAGING_VA: u64 = 0x0000_7FFF_F000_0000;

static SWAP_ENTROPY_SEQ: AtomicU64 = AtomicU64::new(1);
static LAST_NVME_ERR_CODE: AtomicU64 = AtomicU64::new(0);

#[inline]
fn hal_err_code(e: kernel_hal::HalError) -> u64 {
    match e {
        kernel_hal::HalError::InvalidAlignment => 1,
        kernel_hal::HalError::OutOfMemory => 2,
        kernel_hal::HalError::NotMapped => 3,
        kernel_hal::HalError::Exhausted => 4,
        kernel_hal::HalError::Unsupported => 5,
        _ => 9,
    }
}

pub(crate) fn log_nvme_swap_err(tag: &str, cnt: u32, tick: u64, log: &mut impl FnMut(&str)) {
    let (chunk_i, _csts, _cc, herr, cqe_info, pre_info) = last_nvme_diag();
    let mut buf = [0u8; 160];
    struct StackBuf<'a>(&'a mut [u8], usize);
    impl core::fmt::Write for StackBuf<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let rem = self.0.len().saturating_sub(self.1);
            let n = s.len().min(rem);
            self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
            self.1 += n;
            Ok(())
        }
    }
    let mut sb = StackBuf(&mut buf, 0);
    let _ = core::fmt::write(
        &mut sb,
        format_args!(
            "{} #{} t={} ch={} he={} pre={:016x} cq={:016x}",
            tag, cnt, tick, chunk_i, herr, pre_info, cqe_info,
        ),
    );
    let len = sb.1;
    if let Ok(s) = core::str::from_utf8(&buf[..len]) {
        log(s);
    }
}

static LAST_NVME_CQE_INFO: AtomicU64 = AtomicU64::new(0);
static LAST_NVME_PRE_INFO: AtomicU64 = AtomicU64::new(0);

pub(crate) fn last_nvme_diag() -> (u16, u32, u32, u32, u64, u64) {
    let v = LAST_NVME_ERR_CODE.load(Ordering::Relaxed);
    let cqe = LAST_NVME_CQE_INFO.load(Ordering::Relaxed);
    let pre = LAST_NVME_PRE_INFO.load(Ordering::Relaxed);
    (
        ((v >> 48) & 0xFFFF) as u16,
        ((v >> 32) & 0xFFFF) as u32,
        ((v >> 16) & 0xFFFF) as u32,
        (v & 0xFFFF) as u32,
        cqe,
        pre,
    )
}

/// Honest runtime entropy source combining hardware `SECURITY_ENGINE` TRNG (when present)
/// with HAL `timer_ticks()` / `cpu_id()` / `ChaChaShaCsprng` jitter.
pub(crate) struct RuntimeEntropySource<A: Arch> {
    _arch: core::marker::PhantomData<A>,
}

impl<A: Arch> RuntimeEntropySource<A> {
    pub(crate) const fn new() -> Self {
        Self {
            _arch: core::marker::PhantomData,
        }
    }
}

impl<A: Arch> SwapEntropySource for RuntimeEntropySource<A> {
    fn sample_entropy(&mut self) -> Option<([u8; 32], SwapEntropyQuality)> {
        if let Some(ref mut sec) = *SECURITY_ENGINE.lock() {
            let caps = sec.hw.hw_capabilities();
            let raw = sec.hw.hw_random_32();
            if raw.iter().any(|&b| b != 0) && caps.hw_rng {
                return Some((raw, SwapEntropyQuality::HardwareSeeded));
            }
        }

        let mut prng = ChaChaShaCsprng::new(b"dinoforge.mm.live_reclaim.swap_key.v1");
        let mut seed = [0u8; 32];
        let seq = SWAP_ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed);
        let ticks = A::timer_ticks();
        let cpu = A::cpu_id().0 as u64;
        let ptr_mix = (&raw const seed as usize) as u64;
        seed[0..8].copy_from_slice(&ticks.to_le_bytes());
        seed[8..16].copy_from_slice(&seq.to_le_bytes());
        seed[16..24].copy_from_slice(&cpu.to_le_bytes());
        seed[24..32].copy_from_slice(&ptr_mix.to_le_bytes());
        prng.seed_entropy(&seed);
        let out = prng.next_32();
        Some((out, SwapEntropyQuality::SoftwareEntropy))
    }
}

/// Static zero-`dyn` [`SwapBlockTransport`] backed directly by the live PCIe [`NvmeDevice`]
/// controller when `ZC_BLK_RUNTIME.io_ready` is false (`bound.nvme` owns SQ/CQ 1).
///
/// Submits 64 KiB encrypted swap slabs in 4 KiB PRP1+PRP2 NVMe transfers without allocating
/// any extra physical frames during OOM reclamation.
pub(crate) struct NvmeHwSwapTransport<'a>(pub(crate) &'a mut NvmeDevice<KernelCoherentDma>);

impl<PT: PageTable, FA: FrameAllocator> SwapBlockTransport<PT, FA> for NvmeHwSwapTransport<'_> {
    fn sector_size_bytes(&self) -> u32 {
        self.0.hw.sector_size().max(512)
    }

    fn capacity_sectors(&self) -> u64 {
        self.0.hw.sector_count()
    }

    fn write_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let ssz = self.0.hw.sector_size().max(512) as usize;
        let total_sectors = (SWAP_SLAB_BYTES / ssz) as u64;
        if lba_start.saturating_add(total_sectors) > self.0.hw.sector_count() {
            return Err(SwapDmaError::LbaOutOfBounds);
        }

        let buf_va = slab.bytes.as_ptr() as u64;
        if hhdm_offset != 0
            && buf_va >= hhdm_offset
            && (buf_va & 0xFFF) == 0
            && (SWAP_SLAB_BYTES % ssz) == 0
        {
            let base_pa = buf_va - hhdm_offset;
            let mut page_pas = [0u64; 16];
            for (k, slot) in page_pas.iter_mut().enumerate() {
                *slot = base_pa + (k as u64) * 4096;
            }
            match self
                .0
                .hw
                .write_64k_prp::<KernelCoherentDma>(lba_start, &page_pas, buf_va)
            {
                Ok(()) => return Ok(1),
                Err(kernel_hal::HalError::InvalidAlignment) => {}
                Err(e) => {
                    let csts = self.0.hw.regs().read32(drv_nvme::NVME_REG_CSTS) as u64;
                    let cc = self.0.hw.regs().read32(drv_nvme::NVME_REG_CC) as u64;
                    LAST_NVME_ERR_CODE.store(
                        (0xFFFFu64 << 48)
                            | ((csts & 0xFFFF) << 32)
                            | ((cc & 0xFFFF) << 16)
                            | hal_err_code(e),
                        Ordering::Relaxed,
                    );
                    return Err(SwapDmaError::DmaFailed);
                }
            }
        }

        let chunk_bytes = 4096usize;
        let sectors_per_chunk = (chunk_bytes / ssz) as u16;
        let chunks = SWAP_SLAB_BYTES / chunk_bytes;
        for i in 0..chunks {
            let lba = lba_start + (i as u64) * (sectors_per_chunk as u64);
            let off = i * chunk_bytes;
            let cq_virt = self.0.hw.io_queue().cq_virt() as *const drv_nvme::NvmeCqe;
            let pre_cqe = if !cq_virt.is_null() {
                let c1 = unsafe { core::ptr::read_volatile(cq_virt.add(1)) };
                let c2 = unsafe { core::ptr::read_volatile(cq_virt.add(2)) };
                ((c1.cid_status as u64) << 32) | (c2.cid_status as u64)
            } else {
                0
            };
            if let Err(e) = self.0.hw.write_sectors::<KernelCoherentDma>(
                lba,
                sectors_per_chunk,
                &slab.bytes[off..off + chunk_bytes],
            ) {
                let csts = self.0.hw.regs().read32(drv_nvme::NVME_REG_CSTS) as u64;
                let cc = self.0.hw.regs().read32(drv_nvme::NVME_REG_CC) as u64;
                let mut cqe0 = 0u64;
                if !cq_virt.is_null() {
                    let c0 = unsafe { core::ptr::read_volatile(cq_virt) };
                    let c2 = unsafe { core::ptr::read_volatile(cq_virt.add(2)) };
                    cqe0 = ((c0.cid_status as u64) << 32) | (c2.cid_status as u64);
                }
                LAST_NVME_PRE_INFO.store(pre_cqe, Ordering::Relaxed);
                LAST_NVME_CQE_INFO.store(cqe0, Ordering::Relaxed);
                LAST_NVME_ERR_CODE.store(
                    ((i as u64) << 48)
                        | ((csts & 0xFFFF) << 32)
                        | ((cc & 0xFFFF) << 16)
                        | hal_err_code(e),
                    Ordering::Relaxed,
                );
                return Err(SwapDmaError::DmaFailed);
            }
        }
        Ok(chunks)
    }

    fn read_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let ssz = self.0.hw.sector_size().max(512) as usize;
        let total_sectors = (SWAP_SLAB_BYTES / ssz) as u64;
        if lba_start.saturating_add(total_sectors) > self.0.hw.sector_count() {
            return Err(SwapDmaError::LbaOutOfBounds);
        }

        let buf_va = slab.bytes.as_ptr() as u64;
        if hhdm_offset != 0
            && buf_va >= hhdm_offset
            && (buf_va & 0xFFF) == 0
            && (SWAP_SLAB_BYTES % ssz) == 0
        {
            let base_pa = buf_va - hhdm_offset;
            let mut page_pas = [0u64; 16];
            for (k, slot) in page_pas.iter_mut().enumerate() {
                *slot = base_pa + (k as u64) * 4096;
            }
            match self
                .0
                .hw
                .read_64k_prp::<KernelCoherentDma>(lba_start, &page_pas, buf_va)
            {
                Ok(()) => return Ok(1),
                Err(kernel_hal::HalError::InvalidAlignment) => {}
                Err(_) => return Err(SwapDmaError::DmaFailed),
            }
        }

        let chunk_bytes = 4096usize;
        let sectors_per_chunk = (chunk_bytes / ssz) as u16;
        let chunks = SWAP_SLAB_BYTES / chunk_bytes;
        for i in 0..chunks {
            let lba = lba_start + (i as u64) * (sectors_per_chunk as u64);
            let off = i * chunk_bytes;
            self.0
                .hw
                .read_sectors::<KernelCoherentDma>(
                    lba,
                    sectors_per_chunk,
                    &mut slab.bytes[off..off + chunk_bytes],
                )
                .map_err(|_| SwapDmaError::DmaFailed)?;
        }
        Ok(chunks)
    }
}

/// Fallback encrypted 64 KiB swap-slab transport used only when no NVMe or zero-copy block
/// controller is attached (e.g., unit tests or headless VMs without a secondary swap disk).
pub(crate) struct RamSlabSwapTransport {
    pub(crate) slabs: BTreeMap<u64, Box<SwapSlabBuffer>>,
    capacity_sectors: u64,
}

impl RamSlabSwapTransport {
    pub(crate) const fn new() -> Self {
        Self {
            slabs: BTreeMap::new(),
            capacity_sectors: 1_048_576,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.slabs.clear();
    }
}

impl<PT: PageTable, FA: FrameAllocator> SwapBlockTransport<PT, FA> for RamSlabSwapTransport {
    fn sector_size_bytes(&self) -> u32 {
        512
    }

    fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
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
        let mut copy = SwapSlabBuffer::new_boxed();
        copy.bytes.copy_from_slice(&slab.bytes);
        self.slabs.insert(lba_start, copy);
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
        let stored = self.slabs.get(&lba_start).ok_or(SwapDmaError::DmaFailed)?;
        slab.bytes.copy_from_slice(&stored.bytes);
        Ok(1)
    }
}
