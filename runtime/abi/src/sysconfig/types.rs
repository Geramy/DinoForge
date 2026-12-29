pub const SYSCONFIG_MAGIC: [u8; 8] = *b"DFSCFG\0\0";
pub const SYSCONFIG_ABI_VERSION: u32 = 1;
pub const SYSCONFIG_ALIGN: usize = 64;
pub const SYSCONFIG_FLAG_RELEASE: u32 = 1 << 0;
pub const SYSCONFIG_FLAG_SIGNED: u32 = 1 << 1;
pub const SYSCONFIG_FLAG_DEV_UNSIGNED_OK: u32 = 1 << 2;
pub const SYSCONFIG_MIN_SYSTEM_RAM_BYTES: u64 = 256 * 1024 * 1024;
pub const SYSCONFIG_BASE_KERNEL_FOOTPRINT_BYTES: u64 = 32 * 1024 * 1024;
pub const SYSCONFIG_MAX_RAM_BUDGET_PCT: u64 = 65;

pub const NET_MAX_SOCKETS_MIN: u32 = 64;
pub const NET_MAX_SOCKETS_MAX: u32 = 65_536;
pub const NET_TCP_RX_BUF_MIN: u32 = 16 * 1024;
pub const NET_TCP_RX_BUF_MAX: u32 = 16 * 1024 * 1024;
pub const NET_TCP_TX_BUF_MIN: u32 = 16 * 1024;
pub const NET_TCP_TX_BUF_MAX: u32 = 8 * 1024 * 1024;
pub const NET_RX_BATCH_LIMIT_MIN: u32 = 8;
pub const NET_RX_BATCH_LIMIT_MAX: u32 = 1024;
pub const NET_OOO_SEG_LIMIT_MIN: u32 = 8;
pub const NET_OOO_SEG_LIMIT_MAX: u32 = 2048;
pub const NET_UDP_RX_BUF_MIN: u32 = 16 * 1024;
pub const NET_UDP_RX_BUF_MAX: u32 = 4 * 1024 * 1024;
pub const NET_ARP_CACHE_MIN: u32 = 32;
pub const NET_ARP_CACHE_MAX: u32 = 8192;
pub const NET_DNS_CACHE_MIN: u32 = 16;
pub const NET_DNS_CACHE_MAX: u32 = 4096;
pub const NET_VPP_RING_SLOTS_MIN: u32 = 64;
pub const NET_VPP_RING_SLOTS_MAX: u32 = 16_384;

pub const MM_MMAP_MIN_ADDR_MIN: u64 = 4096;
pub const MM_MMAP_MIN_ADDR_MAX: u64 = 1024 * 1024;
pub const MM_ZRAM_MAX_PCT_MIN: u32 = 0;
pub const MM_ZRAM_MAX_PCT_ENABLED_MIN: u32 = 5;
pub const MM_ZRAM_MAX_PCT_MAX: u32 = 60;
pub const MM_SWAP_BATCH_KB_MIN: u32 = 4;
pub const MM_SWAP_BATCH_KB_MAX: u32 = 16 * 1024;
pub const MM_USER_STACK_KB_MIN: u32 = 64;
pub const MM_USER_STACK_KB_MAX: u32 = 64 * 1024;
pub const MM_KERNEL_STACK_KB_MIN: u32 = 16;
pub const MM_KERNEL_STACK_KB_MAX: u32 = 256;
pub const MM_MAX_VMO_COUNT_MIN: u32 = 256;
pub const MM_MAX_VMO_COUNT_MAX: u32 = 1_048_576;
pub const MM_RECLAIM_WATERMARK_PCT_MIN: u32 = 5;
pub const MM_RECLAIM_WATERMARK_PCT_MAX: u32 = 50;
pub const MM_DIRTY_RATIO_PCT_MIN: u32 = 5;
pub const MM_DIRTY_RATIO_PCT_MAX: u32 = 60;
pub const MM_PAGE_ALLOC_RESERVE_KB_MIN: u32 = 1024;
pub const MM_PAGE_ALLOC_RESERVE_KB_MAX: u32 = 512 * 1024;

pub const SCHED_GRACE_WINDOW_NS_MIN: u64 = 100_000;
pub const SCHED_GRACE_WINDOW_NS_MAX: u64 = 100_000_000;
pub const SCHED_MAX_THREADS_MIN: u32 = 64;
pub const SCHED_MAX_THREADS_MAX: u32 = 65_536;
pub const SCHED_MAX_TASKS_MIN: u32 = 32;
pub const SCHED_MAX_TASKS_MAX: u32 = 32_768;
pub const SCHED_TIMESLICE_US_MIN: u32 = 500;
pub const SCHED_TIMESLICE_US_MAX: u32 = 100_000;
pub const SCHED_MIN_GRANULARITY_US_MIN: u32 = 100;
pub const SCHED_MIN_GRANULARITY_US_MAX: u32 = 20_000;
pub const SCHED_WAKEUP_LATENCY_US_MIN: u32 = 50;
pub const SCHED_WAKEUP_LATENCY_US_MAX: u32 = 50_000;
pub const SCHED_RUNQUEUE_DEPTH_LIMIT_MIN: u32 = 16;
pub const SCHED_RUNQUEUE_DEPTH_LIMIT_MAX: u32 = 16_384;
pub const SCHED_RT_BANDWIDTH_PCT_MIN: u32 = 10;
pub const SCHED_RT_BANDWIDTH_PCT_MAX: u32 = 95;

pub const FS_MAX_OPEN_FDS_MIN: u32 = 64;
pub const FS_MAX_OPEN_FDS_MAX: u32 = 1_048_576;
pub const FS_DCACHE_ENTRIES_MIN: u32 = 128;
pub const FS_DCACHE_ENTRIES_MAX: u32 = 1_048_576;
pub const FS_PAGE_CACHE_MB_MIN: u32 = 8;
pub const FS_PAGE_CACHE_MB_MAX: u32 = 65_536;
pub const FS_INODE_CACHE_ENTRIES_MIN: u32 = 128;
pub const FS_INODE_CACHE_ENTRIES_MAX: u32 = 524_288;
pub const FS_JOURNAL_BUFFER_KB_MIN: u32 = 64;
pub const FS_JOURNAL_BUFFER_KB_MAX: u32 = 131_072;
pub const FS_READAHEAD_KB_MIN: u32 = 16;
pub const FS_READAHEAD_KB_MAX: u32 = 16_384;
pub const FS_MAX_MOUNTS_MIN: u32 = 8;
pub const FS_MAX_MOUNTS_MAX: u32 = 1024;

pub const SEC_MIN_ASLR_ENTROPY_BITS_MIN: u32 = 24;
pub const SEC_MIN_ASLR_ENTROPY_BITS_MAX: u32 = 48;
pub const SEC_MAX_PENDING_CONSENTS_MIN: u32 = 16;
pub const SEC_MAX_PENDING_CONSENTS_MAX: u32 = 256;

/// Fixed-ABI header for [`SysConfigBlob`] (192 bytes, 8-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigHeader {
    pub magic: [u8; 8],
    pub abi_version: u32,
    pub struct_size: u32,
    pub generation: u64,
    pub flags: u32,
    pub _pad0: u32,
    pub min_ram_bytes: u64,
    pub estimated_ram_bytes: u64,
    pub payload_sha256: [u8; 32],
    pub ed25519_sig: [u8; 64],
    pub profile_id: [u8; 32],
    pub _reserved: [u64; 2],
}

/// `[net]` subsystem tunable limits (40 bytes, 4-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSysConfig {
    pub max_sockets: u32,
    pub tcp_rx_buf_bytes: u32,
    pub tcp_tx_buf_bytes: u32,
    pub rx_batch_limit: u32,
    pub ooo_seg_limit: u32,
    pub udp_rx_buf_bytes: u32,
    pub arp_cache_entries: u32,
    pub dns_cache_entries: u32,
    pub vpp_ring_slots: u32,
    pub vpp_enabled: u8,
    pub tcp_ecn_enabled: u8,
    pub _pad: [u8; 2],
}

/// `[mm]` memory-management tunable limits (48 bytes, 8-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmSysConfig {
    pub mmap_min_addr: u64,
    pub zram_max_pct: u32,
    pub swap_batch_kb: u32,
    pub user_stack_kb: u32,
    pub kernel_stack_kb: u32,
    pub max_vmo_count: u32,
    pub reclaim_watermark_pct: u32,
    pub dirty_ratio_pct: u32,
    pub page_alloc_reserve_kb: u32,
    pub zram_enabled: u8,
    pub hugepages_enabled: u8,
    pub oom_kill_enabled: u8,
    pub _pad0: u8,
    pub _reserved: u32,
}

/// `[sched]` scheduler tunable limits (40 bytes, 8-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedSysConfig {
    pub grace_window_ns: u64,
    pub max_threads: u32,
    pub max_tasks: u32,
    pub timeslice_us: u32,
    pub min_granularity_us: u32,
    pub wakeup_latency_us: u32,
    pub runqueue_depth_limit: u32,
    pub rt_bandwidth_pct: u32,
    pub preempt_enabled: u8,
    pub idle_halt_enabled: u8,
    pub _pad: [u8; 2],
}

/// `[fs]` filesystem & VFS cache tunable limits (32 bytes, 4-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsSysConfig {
    pub max_open_fds: u32,
    pub dcache_entries: u32,
    pub page_cache_mb: u32,
    pub inode_cache_entries: u32,
    pub journal_buffer_kb: u32,
    pub readahead_kb: u32,
    pub max_mounts: u32,
    pub fbe_required: u8,
    pub aead_verify_reads: u8,
    pub _pad: [u8; 2],
}

/// `[security]` non-downgradeable security invariants (24 bytes, 4-byte aligned, zero implicit padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecuritySysConfig {
    pub enforce_wx: u8,
    pub enforce_sandbox_consent: u8,
    pub enforce_iommu: u8,
    pub allow_unsigned_blob: u8,
    pub enforce_kaslr: u8,
    pub enforce_smep_smap_pan: u8,
    pub enforce_fbe_vault_zeroize: u8,
    pub enforce_measured_boot: u8,
    pub kptr_restrict: u8,
    pub dmesg_restrict: u8,
    pub _pad0: [u8; 2],
    pub min_aslr_entropy_bits: u32,
    pub max_pending_consents: u32,
    pub _reserved: u32,
}

/// Top-level fixed-ABI system configuration blob (384 bytes, 64-byte cache-line aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigBlob {
    pub header: SysConfigHeader,
    pub net: NetSysConfig,
    pub mm: MmSysConfig,
    pub sched: SchedSysConfig,
    pub fs: FsSysConfig,
    pub security: SecuritySysConfig,
    pub _tail_pad: [u8; 8],
}

const _: () = {
    assert!(core::mem::size_of::<SysConfigHeader>() == 192);
    assert!(core::mem::align_of::<SysConfigHeader>() == 8);
    assert!(core::mem::size_of::<NetSysConfig>() == 40);
    assert!(core::mem::align_of::<NetSysConfig>() == 4);
    assert!(core::mem::size_of::<MmSysConfig>() == 48);
    assert!(core::mem::align_of::<MmSysConfig>() == 8);
    assert!(core::mem::size_of::<SchedSysConfig>() == 40);
    assert!(core::mem::align_of::<SchedSysConfig>() == 8);
    assert!(core::mem::size_of::<FsSysConfig>() == 32);
    assert!(core::mem::align_of::<FsSysConfig>() == 4);
    assert!(core::mem::size_of::<SecuritySysConfig>() == 24);
    assert!(core::mem::align_of::<SecuritySysConfig>() == 4);
    assert!(core::mem::size_of::<SysConfigBlob>() == 384);
    assert!(core::mem::align_of::<SysConfigBlob>() == 64);
    assert!(core::mem::offset_of!(SysConfigBlob, net) == 192);
    assert!(core::mem::offset_of!(SysConfigBlob, mm) == 232);
    assert!(core::mem::offset_of!(SysConfigBlob, sched) == 280);
    assert!(core::mem::offset_of!(SysConfigBlob, fs) == 320);
    assert!(core::mem::offset_of!(SysConfigBlob, security) == 352);
    assert!(core::mem::offset_of!(SysConfigBlob, _tail_pad) == 376);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysConfigError {
    InvalidMagic,
    UnsupportedAbiVersion,
    InvalidStructSize,
    DirtyPadding,
    InvalidBoolean(&'static str),
    OutOfBounds(&'static str),
    RelationalInvariant(&'static str),
    SecurityDowngrade(&'static str),
    InsufficientSystemRam,
    HeaderRamMismatch,
    RamOversubscription,
    GenerationRollback,
    PayloadHashMismatch,
}
