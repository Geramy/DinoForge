use core::mem::offset_of;

use super::types::{
    FS_DCACHE_ENTRIES_MAX, FS_DCACHE_ENTRIES_MIN, FS_INODE_CACHE_ENTRIES_MAX,
    FS_INODE_CACHE_ENTRIES_MIN, FS_JOURNAL_BUFFER_KB_MAX, FS_JOURNAL_BUFFER_KB_MIN,
    FS_MAX_MOUNTS_MAX, FS_MAX_MOUNTS_MIN, FS_MAX_OPEN_FDS_MAX, FS_MAX_OPEN_FDS_MIN,
    FS_PAGE_CACHE_MB_MAX, FS_PAGE_CACHE_MB_MIN, FS_READAHEAD_KB_MAX, FS_READAHEAD_KB_MIN,
    FsSysConfig, MM_DIRTY_RATIO_PCT_MAX, MM_DIRTY_RATIO_PCT_MIN, MM_KERNEL_STACK_KB_MAX,
    MM_KERNEL_STACK_KB_MIN, MM_MAX_VMO_COUNT_MAX, MM_MAX_VMO_COUNT_MIN, MM_MMAP_MIN_ADDR_MAX,
    MM_MMAP_MIN_ADDR_MIN, MM_PAGE_ALLOC_RESERVE_KB_MAX, MM_PAGE_ALLOC_RESERVE_KB_MIN,
    MM_RECLAIM_WATERMARK_PCT_MAX, MM_RECLAIM_WATERMARK_PCT_MIN, MM_SWAP_BATCH_KB_MAX,
    MM_SWAP_BATCH_KB_MIN, MM_USER_STACK_KB_MAX, MM_USER_STACK_KB_MIN, MM_ZRAM_MAX_PCT_MAX,
    MM_ZRAM_MAX_PCT_MIN, MmSysConfig, NET_ARP_CACHE_MAX, NET_ARP_CACHE_MIN, NET_DNS_CACHE_MAX,
    NET_DNS_CACHE_MIN, NET_MAX_SOCKETS_MAX, NET_MAX_SOCKETS_MIN, NET_OOO_SEG_LIMIT_MAX,
    NET_OOO_SEG_LIMIT_MIN, NET_RX_BATCH_LIMIT_MAX, NET_RX_BATCH_LIMIT_MIN, NET_TCP_RX_BUF_MAX,
    NET_TCP_RX_BUF_MIN, NET_TCP_TX_BUF_MAX, NET_TCP_TX_BUF_MIN, NET_UDP_RX_BUF_MAX,
    NET_UDP_RX_BUF_MIN, NET_VPP_RING_SLOTS_MAX, NET_VPP_RING_SLOTS_MIN, NetSysConfig,
    SCHED_GRACE_WINDOW_NS_MAX, SCHED_GRACE_WINDOW_NS_MIN, SCHED_MAX_TASKS_MAX,
    SCHED_MAX_TASKS_MIN, SCHED_MAX_THREADS_MAX, SCHED_MAX_THREADS_MIN,
    SCHED_MIN_GRANULARITY_US_MAX, SCHED_MIN_GRANULARITY_US_MIN, SCHED_RT_BANDWIDTH_PCT_MAX,
    SCHED_RT_BANDWIDTH_PCT_MIN, SCHED_RUNQUEUE_DEPTH_LIMIT_MAX, SCHED_RUNQUEUE_DEPTH_LIMIT_MIN,
    SCHED_TIMESLICE_US_MAX, SCHED_TIMESLICE_US_MIN, SCHED_WAKEUP_LATENCY_US_MAX,
    SCHED_WAKEUP_LATENCY_US_MIN, SEC_MAX_PENDING_CONSENTS_MAX, SEC_MAX_PENDING_CONSENTS_MIN,
    SEC_MIN_ASLR_ENTROPY_BITS_MAX, SEC_MIN_ASLR_ENTROPY_BITS_MIN, SchedSysConfig, SecuritySysConfig,
    SysConfigBlob,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysConfigSection {
    Net,
    Mm,
    Sched,
    Fs,
    Security,
}

impl SysConfigSection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Net => "net",
            Self::Mm => "mm",
            Self::Sched => "sched",
            Self::Fs => "fs",
            Self::Security => "security",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysConfigFieldKind {
    Bool,
    U32,
    U64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigFieldMeta {
    pub section: SysConfigSection,
    pub key: &'static str,
    pub kind: SysConfigFieldKind,
    pub min: u64,
    pub max: u64,
    pub non_downgradeable: bool,
    pub offset_in_blob: usize,
}

const fn meta(
    section: SysConfigSection,
    key: &'static str,
    kind: SysConfigFieldKind,
    min: u64,
    max: u64,
    non_downgradeable: bool,
    offset_in_blob: usize,
) -> SysConfigFieldMeta {
    SysConfigFieldMeta {
        section,
        key,
        kind,
        min,
        max,
        non_downgradeable,
        offset_in_blob,
    }
}

const NET_OFF: usize = offset_of!(SysConfigBlob, net);
const MM_OFF: usize = offset_of!(SysConfigBlob, mm);
const SCHED_OFF: usize = offset_of!(SysConfigBlob, sched);
const FS_OFF: usize = offset_of!(SysConfigBlob, fs);
const SEC_OFF: usize = offset_of!(SysConfigBlob, security);

/// `#![no_std]` schema table describing every tunable and invariant in [`SysConfigBlob`].
pub const SYSCONFIG_SCHEMA_FIELDS: &[SysConfigFieldMeta] = &[
    meta(SysConfigSection::Net, "max_sockets", SysConfigFieldKind::U32, NET_MAX_SOCKETS_MIN as u64, NET_MAX_SOCKETS_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, max_sockets)),
    meta(SysConfigSection::Net, "tcp_rx_buf_bytes", SysConfigFieldKind::U32, NET_TCP_RX_BUF_MIN as u64, NET_TCP_RX_BUF_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, tcp_rx_buf_bytes)),
    meta(SysConfigSection::Net, "tcp_tx_buf_bytes", SysConfigFieldKind::U32, NET_TCP_TX_BUF_MIN as u64, NET_TCP_TX_BUF_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, tcp_tx_buf_bytes)),
    meta(SysConfigSection::Net, "rx_batch_limit", SysConfigFieldKind::U32, NET_RX_BATCH_LIMIT_MIN as u64, NET_RX_BATCH_LIMIT_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, rx_batch_limit)),
    meta(SysConfigSection::Net, "ooo_seg_limit", SysConfigFieldKind::U32, NET_OOO_SEG_LIMIT_MIN as u64, NET_OOO_SEG_LIMIT_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, ooo_seg_limit)),
    meta(SysConfigSection::Net, "udp_rx_buf_bytes", SysConfigFieldKind::U32, NET_UDP_RX_BUF_MIN as u64, NET_UDP_RX_BUF_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, udp_rx_buf_bytes)),
    meta(SysConfigSection::Net, "arp_cache_entries", SysConfigFieldKind::U32, NET_ARP_CACHE_MIN as u64, NET_ARP_CACHE_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, arp_cache_entries)),
    meta(SysConfigSection::Net, "dns_cache_entries", SysConfigFieldKind::U32, NET_DNS_CACHE_MIN as u64, NET_DNS_CACHE_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, dns_cache_entries)),
    meta(SysConfigSection::Net, "vpp_ring_slots", SysConfigFieldKind::U32, NET_VPP_RING_SLOTS_MIN as u64, NET_VPP_RING_SLOTS_MAX as u64, false, NET_OFF + offset_of!(NetSysConfig, vpp_ring_slots)),
    meta(SysConfigSection::Net, "vpp_enabled", SysConfigFieldKind::Bool, 0, 1, false, NET_OFF + offset_of!(NetSysConfig, vpp_enabled)),
    meta(SysConfigSection::Net, "tcp_ecn_enabled", SysConfigFieldKind::Bool, 0, 1, false, NET_OFF + offset_of!(NetSysConfig, tcp_ecn_enabled)),
    meta(SysConfigSection::Mm, "mmap_min_addr", SysConfigFieldKind::U64, MM_MMAP_MIN_ADDR_MIN, MM_MMAP_MIN_ADDR_MAX, true, MM_OFF + offset_of!(MmSysConfig, mmap_min_addr)),
    meta(SysConfigSection::Mm, "zram_max_pct", SysConfigFieldKind::U32, MM_ZRAM_MAX_PCT_MIN as u64, MM_ZRAM_MAX_PCT_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, zram_max_pct)),
    meta(SysConfigSection::Mm, "swap_batch_kb", SysConfigFieldKind::U32, MM_SWAP_BATCH_KB_MIN as u64, MM_SWAP_BATCH_KB_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, swap_batch_kb)),
    meta(SysConfigSection::Mm, "user_stack_kb", SysConfigFieldKind::U32, MM_USER_STACK_KB_MIN as u64, MM_USER_STACK_KB_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, user_stack_kb)),
    meta(SysConfigSection::Mm, "kernel_stack_kb", SysConfigFieldKind::U32, MM_KERNEL_STACK_KB_MIN as u64, MM_KERNEL_STACK_KB_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, kernel_stack_kb)),
    meta(SysConfigSection::Mm, "max_vmo_count", SysConfigFieldKind::U32, MM_MAX_VMO_COUNT_MIN as u64, MM_MAX_VMO_COUNT_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, max_vmo_count)),
    meta(SysConfigSection::Mm, "reclaim_watermark_pct", SysConfigFieldKind::U32, MM_RECLAIM_WATERMARK_PCT_MIN as u64, MM_RECLAIM_WATERMARK_PCT_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, reclaim_watermark_pct)),
    meta(SysConfigSection::Mm, "dirty_ratio_pct", SysConfigFieldKind::U32, MM_DIRTY_RATIO_PCT_MIN as u64, MM_DIRTY_RATIO_PCT_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, dirty_ratio_pct)),
    meta(SysConfigSection::Mm, "page_alloc_reserve_kb", SysConfigFieldKind::U32, MM_PAGE_ALLOC_RESERVE_KB_MIN as u64, MM_PAGE_ALLOC_RESERVE_KB_MAX as u64, false, MM_OFF + offset_of!(MmSysConfig, page_alloc_reserve_kb)),
    meta(SysConfigSection::Mm, "zram_enabled", SysConfigFieldKind::Bool, 0, 1, false, MM_OFF + offset_of!(MmSysConfig, zram_enabled)),
    meta(SysConfigSection::Mm, "hugepages_enabled", SysConfigFieldKind::Bool, 0, 1, false, MM_OFF + offset_of!(MmSysConfig, hugepages_enabled)),
    meta(SysConfigSection::Mm, "oom_kill_enabled", SysConfigFieldKind::Bool, 0, 1, false, MM_OFF + offset_of!(MmSysConfig, oom_kill_enabled)),
    meta(SysConfigSection::Sched, "grace_window_ns", SysConfigFieldKind::U64, SCHED_GRACE_WINDOW_NS_MIN, SCHED_GRACE_WINDOW_NS_MAX, false, SCHED_OFF + offset_of!(SchedSysConfig, grace_window_ns)),
    meta(SysConfigSection::Sched, "max_threads", SysConfigFieldKind::U32, SCHED_MAX_THREADS_MIN as u64, SCHED_MAX_THREADS_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, max_threads)),
    meta(SysConfigSection::Sched, "max_tasks", SysConfigFieldKind::U32, SCHED_MAX_TASKS_MIN as u64, SCHED_MAX_TASKS_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, max_tasks)),
    meta(SysConfigSection::Sched, "timeslice_us", SysConfigFieldKind::U32, SCHED_TIMESLICE_US_MIN as u64, SCHED_TIMESLICE_US_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, timeslice_us)),
    meta(SysConfigSection::Sched, "min_granularity_us", SysConfigFieldKind::U32, SCHED_MIN_GRANULARITY_US_MIN as u64, SCHED_MIN_GRANULARITY_US_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, min_granularity_us)),
    meta(SysConfigSection::Sched, "wakeup_latency_us", SysConfigFieldKind::U32, SCHED_WAKEUP_LATENCY_US_MIN as u64, SCHED_WAKEUP_LATENCY_US_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, wakeup_latency_us)),
    meta(SysConfigSection::Sched, "runqueue_depth_limit", SysConfigFieldKind::U32, SCHED_RUNQUEUE_DEPTH_LIMIT_MIN as u64, SCHED_RUNQUEUE_DEPTH_LIMIT_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, runqueue_depth_limit)),
    meta(SysConfigSection::Sched, "rt_bandwidth_pct", SysConfigFieldKind::U32, SCHED_RT_BANDWIDTH_PCT_MIN as u64, SCHED_RT_BANDWIDTH_PCT_MAX as u64, false, SCHED_OFF + offset_of!(SchedSysConfig, rt_bandwidth_pct)),
    meta(SysConfigSection::Sched, "preempt_enabled", SysConfigFieldKind::Bool, 0, 1, false, SCHED_OFF + offset_of!(SchedSysConfig, preempt_enabled)),
    meta(SysConfigSection::Sched, "idle_halt_enabled", SysConfigFieldKind::Bool, 0, 1, false, SCHED_OFF + offset_of!(SchedSysConfig, idle_halt_enabled)),
    meta(SysConfigSection::Fs, "max_open_fds", SysConfigFieldKind::U32, FS_MAX_OPEN_FDS_MIN as u64, FS_MAX_OPEN_FDS_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, max_open_fds)),
    meta(SysConfigSection::Fs, "dcache_entries", SysConfigFieldKind::U32, FS_DCACHE_ENTRIES_MIN as u64, FS_DCACHE_ENTRIES_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, dcache_entries)),
    meta(SysConfigSection::Fs, "page_cache_mb", SysConfigFieldKind::U32, FS_PAGE_CACHE_MB_MIN as u64, FS_PAGE_CACHE_MB_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, page_cache_mb)),
    meta(SysConfigSection::Fs, "inode_cache_entries", SysConfigFieldKind::U32, FS_INODE_CACHE_ENTRIES_MIN as u64, FS_INODE_CACHE_ENTRIES_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, inode_cache_entries)),
    meta(SysConfigSection::Fs, "journal_buffer_kb", SysConfigFieldKind::U32, FS_JOURNAL_BUFFER_KB_MIN as u64, FS_JOURNAL_BUFFER_KB_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, journal_buffer_kb)),
    meta(SysConfigSection::Fs, "readahead_kb", SysConfigFieldKind::U32, FS_READAHEAD_KB_MIN as u64, FS_READAHEAD_KB_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, readahead_kb)),
    meta(SysConfigSection::Fs, "max_mounts", SysConfigFieldKind::U32, FS_MAX_MOUNTS_MIN as u64, FS_MAX_MOUNTS_MAX as u64, false, FS_OFF + offset_of!(FsSysConfig, max_mounts)),
    meta(SysConfigSection::Fs, "fbe_required", SysConfigFieldKind::Bool, 1, 1, true, FS_OFF + offset_of!(FsSysConfig, fbe_required)),
    meta(SysConfigSection::Fs, "aead_verify_reads", SysConfigFieldKind::Bool, 1, 1, true, FS_OFF + offset_of!(FsSysConfig, aead_verify_reads)),
    meta(SysConfigSection::Security, "enforce_wx", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_wx)),
    meta(SysConfigSection::Security, "enforce_sandbox_consent", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_sandbox_consent)),
    meta(SysConfigSection::Security, "enforce_iommu", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_iommu)),
    meta(SysConfigSection::Security, "allow_unsigned_blob", SysConfigFieldKind::Bool, 0, 0, true, SEC_OFF + offset_of!(SecuritySysConfig, allow_unsigned_blob)),
    meta(SysConfigSection::Security, "enforce_kaslr", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_kaslr)),
    meta(SysConfigSection::Security, "enforce_smep_smap_pan", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_smep_smap_pan)),
    meta(SysConfigSection::Security, "enforce_fbe_vault_zeroize", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_fbe_vault_zeroize)),
    meta(SysConfigSection::Security, "enforce_measured_boot", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, enforce_measured_boot)),
    meta(SysConfigSection::Security, "kptr_restrict", SysConfigFieldKind::Bool, 1, 1, true, SEC_OFF + offset_of!(SecuritySysConfig, kptr_restrict)),
    meta(SysConfigSection::Security, "dmesg_restrict", SysConfigFieldKind::Bool, 0, 1, false, SEC_OFF + offset_of!(SecuritySysConfig, dmesg_restrict)),
    meta(SysConfigSection::Security, "min_aslr_entropy_bits", SysConfigFieldKind::U32, SEC_MIN_ASLR_ENTROPY_BITS_MIN as u64, SEC_MIN_ASLR_ENTROPY_BITS_MAX as u64, true, SEC_OFF + offset_of!(SecuritySysConfig, min_aslr_entropy_bits)),
    meta(SysConfigSection::Security, "max_pending_consents", SysConfigFieldKind::U32, SEC_MAX_PENDING_CONSENTS_MIN as u64, SEC_MAX_PENDING_CONSENTS_MAX as u64, false, SEC_OFF + offset_of!(SecuritySysConfig, max_pending_consents)),
];
