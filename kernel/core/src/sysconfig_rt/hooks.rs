use crate::sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use runtime_abi::sysconfig::SysConfigBlob;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub(super) struct AlignedSysConfigPage(pub(super) [u8; 4096]);

impl AlignedSysConfigPage {
    pub(super) const fn from_blob(blob: &SysConfigBlob) -> Self {
        let mut buf = [0u8; 4096];
        let src = unsafe {
            core::slice::from_raw_parts(
                (blob as *const SysConfigBlob) as *const u8,
                core::mem::size_of::<SysConfigBlob>(),
            )
        };
        let mut i = 0;
        while i < src.len() {
            buf[i] = src[i];
            i += 1;
        }
        Self(buf)
    }
}

/// Double-buffered page-aligned `SysConfigBlob` storage for lock-free RCU epoch reads.
static mut RCU_SLOTS: [AlignedSysConfigPage; 2] = [
    AlignedSysConfigPage::from_blob(&SysConfigBlob::baseline_2g()),
    AlignedSysConfigPage::from_blob(&SysConfigBlob::baseline_2g()),
];

pub(super) static ACTIVE_SLOT: AtomicUsize = AtomicUsize::new(0);
pub(super) static RCU_EPOCH: AtomicU64 = AtomicU64::new(1);
pub(super) static ACTIVE_GENERATION: AtomicU64 = AtomicU64::new(1);
pub(super) static PENDING_GENERATION: AtomicU64 = AtomicU64::new(0);
pub(super) static ACTIVE_PHYS_PA: AtomicU64 = AtomicU64::new(0);
pub(super) static ACTIVE_KERNEL_RO_VA: AtomicU64 = AtomicU64::new(0);
pub(super) static STATUS_FLAGS: AtomicU32 = AtomicU32::new(0);
static SYSTEM_RAM_BYTES: AtomicU64 = AtomicU64::new(2 * 1024 * 1024 * 1024);

static ROOT_VK_SET: AtomicBool = AtomicBool::new(false);
static ROOT_VK_BYTES: SpinLock<[u8; 32]> = SpinLock::new([0u8; 32]);
static APPROVED_CONSENT_GEN: SpinLock<([u8; 24], usize, u64)> = SpinLock::new(([0u8; 24], 0, 0));
pub(super) static WRITE_LOCK: SpinLock<()> = SpinLock::new(());
pub(super) static LIVE_SLABS_ACTIVE: AtomicBool = AtomicBool::new(false);
static LAST_REBOOT_CHECK_SEQ: AtomicU8 = AtomicU8::new(0);

/// Lock-free atomic static-key / live-tunable hooks updated atomically during RCU epoch swap.
pub struct SysConfigLiveHooks {
    pub vpp_enabled: AtomicBool,
    pub tcp_ecn_enabled: AtomicBool,
    pub zram_enabled: AtomicBool,
    pub preempt_enabled: AtomicBool,
    pub idle_halt_enabled: AtomicBool,
    pub aead_verify_reads: AtomicBool,
    pub max_sockets: AtomicU32,
    pub tcp_rx_buf_bytes: AtomicU32,
    pub tcp_tx_buf_bytes: AtomicU32,
    pub udp_rx_buf_bytes: AtomicU32,
    pub arp_cache_entries: AtomicU32,
    pub rx_batch_limit: AtomicU32,
    pub ooo_seg_limit: AtomicU32,
    pub zram_max_pct: AtomicU32,
    pub swap_batch_kb: AtomicU32,
    pub user_stack_kb: AtomicU32,
    pub max_vmo_count: AtomicU32,
    pub reclaim_watermark_pct: AtomicU32,
    pub dirty_ratio_pct: AtomicU32,
    pub max_threads: AtomicU32,
    pub max_tasks: AtomicU32,
    pub timeslice_us: AtomicU32,
    pub min_granularity_us: AtomicU32,
    pub wakeup_latency_us: AtomicU32,
    pub base_slice_us: AtomicU32,
    pub batch_slice_us: AtomicU32,
    pub run_to_parity: AtomicBool,
    pub runqueue_depth_limit: AtomicU32,
    pub max_open_fds: AtomicU32,
    pub readahead_kb: AtomicU32,
    pub page_cache_mb: AtomicU32,
    pub grace_window_ns: AtomicU64,
    pub epoch: AtomicU64,
}

impl SysConfigLiveHooks {
    const fn from_blob(b: &SysConfigBlob) -> Self {
        Self {
            vpp_enabled: AtomicBool::new(b.net.vpp_enabled != 0),
            tcp_ecn_enabled: AtomicBool::new(b.net.tcp_ecn_enabled != 0),
            zram_enabled: AtomicBool::new(b.mm.zram_enabled != 0),
            preempt_enabled: AtomicBool::new(b.sched.preempt_enabled != 0),
            idle_halt_enabled: AtomicBool::new(b.sched.idle_halt_enabled != 0),
            aead_verify_reads: AtomicBool::new(b.fs.aead_verify_reads != 0),
            max_sockets: AtomicU32::new(b.net.max_sockets),
            tcp_rx_buf_bytes: AtomicU32::new(b.net.tcp_rx_buf_bytes),
            tcp_tx_buf_bytes: AtomicU32::new(b.net.tcp_tx_buf_bytes),
            udp_rx_buf_bytes: AtomicU32::new(b.net.udp_rx_buf_bytes),
            arp_cache_entries: AtomicU32::new(b.net.arp_cache_entries),
            rx_batch_limit: AtomicU32::new(b.net.rx_batch_limit),
            ooo_seg_limit: AtomicU32::new(b.net.ooo_seg_limit),
            zram_max_pct: AtomicU32::new(b.mm.zram_max_pct),
            swap_batch_kb: AtomicU32::new(b.mm.swap_batch_kb),
            user_stack_kb: AtomicU32::new(b.mm.user_stack_kb),
            max_vmo_count: AtomicU32::new(b.mm.max_vmo_count),
            reclaim_watermark_pct: AtomicU32::new(b.mm.reclaim_watermark_pct),
            dirty_ratio_pct: AtomicU32::new(b.mm.dirty_ratio_pct),
            max_threads: AtomicU32::new(b.sched.max_threads),
            max_tasks: AtomicU32::new(b.sched.max_tasks),
            timeslice_us: AtomicU32::new(b.sched.timeslice_us),
            min_granularity_us: AtomicU32::new(b.sched.min_granularity_us),
            wakeup_latency_us: AtomicU32::new(b.sched.wakeup_latency_us),
            base_slice_us: AtomicU32::new(if b.sched.wakeup_latency_us <= 2_000 {
                3_000
            } else if b.sched.wakeup_latency_us > 10_000 {
                10_000
            } else {
                b.sched.wakeup_latency_us
            }),
            batch_slice_us: AtomicU32::new({
                let ts = if b.sched.timeslice_us < 10_000 { 10_000 } else { b.sched.timeslice_us };
                let scaled = (ts as u64 * 12) / 10;
                if scaled < 3_000 {
                    3_000
                } else if scaled > 50_000 {
                    50_000
                } else {
                    scaled as u32
                }
            }),
            run_to_parity: AtomicBool::new(b.sched.min_granularity_us > 0),
            runqueue_depth_limit: AtomicU32::new(b.sched.runqueue_depth_limit),
            max_open_fds: AtomicU32::new(b.fs.max_open_fds),
            readahead_kb: AtomicU32::new(b.fs.readahead_kb),
            page_cache_mb: AtomicU32::new(b.fs.page_cache_mb),
            grace_window_ns: AtomicU64::new(b.sched.grace_window_ns),
            epoch: AtomicU64::new(1),
        }
    }

    pub(super) fn update(&self, b: &SysConfigBlob, new_epoch: u64) {
        self.vpp_enabled
            .store(b.net.vpp_enabled != 0, Ordering::Release);
        self.tcp_ecn_enabled
            .store(b.net.tcp_ecn_enabled != 0, Ordering::Release);
        self.zram_enabled
            .store(b.mm.zram_enabled != 0, Ordering::Release);
        self.preempt_enabled
            .store(b.sched.preempt_enabled != 0, Ordering::Release);
        self.idle_halt_enabled
            .store(b.sched.idle_halt_enabled != 0, Ordering::Release);
        self.aead_verify_reads
            .store(b.fs.aead_verify_reads != 0, Ordering::Release);
        self.max_sockets.store(b.net.max_sockets, Ordering::Release);
        self.tcp_rx_buf_bytes
            .store(b.net.tcp_rx_buf_bytes, Ordering::Release);
        self.tcp_tx_buf_bytes
            .store(b.net.tcp_tx_buf_bytes, Ordering::Release);
        self.udp_rx_buf_bytes
            .store(b.net.udp_rx_buf_bytes, Ordering::Release);
        self.arp_cache_entries
            .store(b.net.arp_cache_entries, Ordering::Release);
        self.rx_batch_limit
            .store(b.net.rx_batch_limit, Ordering::Release);
        self.ooo_seg_limit
            .store(b.net.ooo_seg_limit, Ordering::Release);
        self.zram_max_pct.store(b.mm.zram_max_pct, Ordering::Release);
        self.swap_batch_kb
            .store(b.mm.swap_batch_kb, Ordering::Release);
        self.user_stack_kb
            .store(b.mm.user_stack_kb, Ordering::Release);
        self.max_vmo_count
            .store(b.mm.max_vmo_count, Ordering::Release);
        self.reclaim_watermark_pct
            .store(b.mm.reclaim_watermark_pct, Ordering::Release);
        self.dirty_ratio_pct
            .store(b.mm.dirty_ratio_pct, Ordering::Release);
        self.max_threads.store(b.sched.max_threads, Ordering::Release);
        self.max_tasks.store(b.sched.max_tasks, Ordering::Release);
        self.timeslice_us
            .store(b.sched.timeslice_us, Ordering::Release);
        self.min_granularity_us
            .store(b.sched.min_granularity_us, Ordering::Release);
        self.wakeup_latency_us
            .store(b.sched.wakeup_latency_us, Ordering::Release);
        let base_us = if b.sched.wakeup_latency_us <= 2_000 {
            3_000
        } else {
            b.sched.wakeup_latency_us.clamp(500, 10_000)
        };
        let batch_us =
            (((b.sched.timeslice_us.max(10_000) as u64) * 12) / 10).clamp(3_000, 50_000) as u32;
        self.base_slice_us.store(base_us, Ordering::Release);
        self.batch_slice_us.store(batch_us, Ordering::Release);
        self.run_to_parity
            .store(b.sched.min_granularity_us > 0, Ordering::Release);
        self.runqueue_depth_limit
            .store(b.sched.runqueue_depth_limit, Ordering::Release);
        self.max_open_fds
            .store(b.fs.max_open_fds, Ordering::Release);
        self.readahead_kb.store(b.fs.readahead_kb, Ordering::Release);
        self.page_cache_mb
            .store(b.fs.page_cache_mb, Ordering::Release);
        self.grace_window_ns
            .store(b.sched.grace_window_ns, Ordering::Release);
        self.epoch.store(new_epoch, Ordering::Release);
    }
}

/// Global lock-free hot-path live hooks (`pr1.4` consumers read directly with zero locking).
pub static SYSCONFIG_LIVE: SysConfigLiveHooks =
    SysConfigLiveHooks::from_blob(&SysConfigBlob::baseline_2g());

pub(super) unsafe fn read_slot_blob(slot: usize) -> SysConfigBlob {
    unsafe {
        let ptr = RCU_SLOTS[slot & 1].0.as_ptr() as *const SysConfigBlob;
        core::ptr::read(ptr)
    }
}

pub(super) unsafe fn write_slot_page(slot: usize, page: AlignedSysConfigPage) {
    unsafe {
        RCU_SLOTS[slot & 1] = page;
    }
}

pub(super) unsafe fn slot_bytes_ptr(slot: usize) -> *const u8 {
    unsafe { RCU_SLOTS[slot & 1].0.as_ptr() }
}

/// Configures the system physical RAM ceiling used by kernel `SysConfigBlob` validation.
pub fn set_system_ram_bytes(ram_bytes: u64) {
    SYSTEM_RAM_BYTES.store(ram_bytes, Ordering::Release);
}

pub fn system_ram_bytes() -> u64 {
    SYSTEM_RAM_BYTES.load(Ordering::Acquire)
}

/// Registers (or clears) the kernel root Ed25519 verifying public key for `SysConfigBlob`.
pub fn set_root_verifying_key(vk: Option<[u8; 32]>) {
    match vk {
        Some(bytes) => {
            *ROOT_VK_BYTES.lock() = bytes;
            ROOT_VK_SET.store(true, Ordering::Release);
        }
        None => {
            *ROOT_VK_BYTES.lock() = [0u8; 32];
            ROOT_VK_SET.store(false, Ordering::Release);
        }
    }
}

pub fn root_verifying_key() -> Option<[u8; 32]> {
    if ROOT_VK_SET.load(Ordering::Acquire) {
        Some(*ROOT_VK_BYTES.lock())
    } else {
        None
    }
}

pub fn record_approved_sysconfig_generation(app_id: &str, generation: u64) {
    let mut buf = [0u8; 24];
    let len = app_id.len().min(24);
    buf[..len].copy_from_slice(&app_id.as_bytes()[..len]);
    *APPROVED_CONSENT_GEN.lock() = (buf, len, generation);
}

pub fn take_approved_sysconfig_generation(app_id: &str, generation: u64) -> bool {
    let mut g = APPROVED_CONSENT_GEN.lock();
    let len = g.1.min(24);
    if g.2 == generation && g.2 != 0 && &g.0[..len] == app_id.as_bytes() {
        *g = ([0u8; 24], 0, 0);
        true
    } else {
        false
    }
}

pub fn set_pending_generation(gen_num: u64) {
    PENDING_GENERATION.store(gen_num, Ordering::Release);
}

pub fn pending_generation() -> u64 {
    PENDING_GENERATION.load(Ordering::Acquire)
}

pub fn active_epoch() -> u64 {
    RCU_EPOCH.load(Ordering::Acquire)
}

pub fn active_generation() -> u64 {
    ACTIVE_GENERATION.load(Ordering::Acquire)
}

pub fn active_phys_pa() -> u64 {
    ACTIVE_PHYS_PA.load(Ordering::Acquire)
}

pub fn active_kernel_ro_va() -> u64 {
    ACTIVE_KERNEL_RO_VA.load(Ordering::Acquire)
}

pub fn active_status_flags() -> u32 {
    STATUS_FLAGS.load(Ordering::Acquire)
}

/// Returns a lock-free RCU snapshot of the currently active [`SysConfigBlob`].
#[inline]
pub fn current() -> SysConfigBlob {
    read_active_blob()
}

/// Returns a reference to the lock-free atomic live hooks updated on every RCU swap.
#[inline]
pub fn live_hooks() -> &'static SysConfigLiveHooks {
    &SYSCONFIG_LIVE
}

/// Returns `true` once at least one verified `SysConfigBlob` has been applied at boot or runtime.
#[inline]
pub fn live_slabs_active() -> bool {
    LIVE_SLABS_ACTIVE.load(Ordering::Acquire)
}

/// Lock-free RCU seqlock read of the active [`SysConfigBlob`].
pub fn read_active_blob() -> SysConfigBlob {
    loop {
        let e1 = RCU_EPOCH.load(Ordering::Acquire);
        let slot = ACTIVE_SLOT.load(Ordering::Acquire) & 1;
        let blob = unsafe { read_slot_blob(slot) };
        core::sync::atomic::fence(Ordering::Acquire);
        let e2 = RCU_EPOCH.load(Ordering::Acquire);
        if e1 == e2 {
            return blob;
        }
    }
}

/// Resets `sysconfig_rt` state to `baseline_2g()` for isolated unit tests.
pub fn reset_for_test() {
    let _g = WRITE_LOCK.lock();
    let base = SysConfigBlob::baseline_2g();
    let page = AlignedSysConfigPage::from_blob(&base);
    unsafe {
        write_slot_page(0, page);
        write_slot_page(1, page);
    }
    ACTIVE_SLOT.store(0, Ordering::Release);
    RCU_EPOCH.store(1, Ordering::Release);
    ACTIVE_GENERATION.store(base.header.generation, Ordering::Release);
    PENDING_GENERATION.store(0, Ordering::Release);
    ACTIVE_PHYS_PA.store(0, Ordering::Release);
    ACTIVE_KERNEL_RO_VA.store(0, Ordering::Release);
    STATUS_FLAGS.store(0, Ordering::Release);
    SYSTEM_RAM_BYTES.store(2 * 1024 * 1024 * 1024, Ordering::Release);
    ROOT_VK_SET.store(false, Ordering::Release);
    *ROOT_VK_BYTES.lock() = [0u8; 32];
    *APPROVED_CONSENT_GEN.lock() = ([0u8; 24], 0, 0);
    LIVE_SLABS_ACTIVE.store(false, Ordering::Release);
    SYSCONFIG_LIVE.update(&base, 1);
    LAST_REBOOT_CHECK_SEQ.store(0, Ordering::Release);
}
