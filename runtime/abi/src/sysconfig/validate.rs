use super::types::{
    FS_DCACHE_ENTRIES_MAX, FS_DCACHE_ENTRIES_MIN, FS_INODE_CACHE_ENTRIES_MAX,
    FS_INODE_CACHE_ENTRIES_MIN, FS_JOURNAL_BUFFER_KB_MAX, FS_JOURNAL_BUFFER_KB_MIN,
    FS_MAX_MOUNTS_MAX, FS_MAX_MOUNTS_MIN, FS_MAX_OPEN_FDS_MAX, FS_MAX_OPEN_FDS_MIN,
    FS_PAGE_CACHE_MB_MAX, FS_PAGE_CACHE_MB_MIN, FS_READAHEAD_KB_MAX, FS_READAHEAD_KB_MIN,
    MM_DIRTY_RATIO_PCT_MAX, MM_DIRTY_RATIO_PCT_MIN, MM_KERNEL_STACK_KB_MAX, MM_KERNEL_STACK_KB_MIN,
    MM_MAX_VMO_COUNT_MAX, MM_MAX_VMO_COUNT_MIN, MM_MMAP_MIN_ADDR_MAX, MM_PAGE_ALLOC_RESERVE_KB_MAX,
    MM_PAGE_ALLOC_RESERVE_KB_MIN, MM_RECLAIM_WATERMARK_PCT_MAX, MM_RECLAIM_WATERMARK_PCT_MIN,
    MM_SWAP_BATCH_KB_MAX, MM_SWAP_BATCH_KB_MIN, MM_USER_STACK_KB_MAX, MM_USER_STACK_KB_MIN,
    MM_ZRAM_MAX_PCT_ENABLED_MIN, MM_ZRAM_MAX_PCT_MAX, NET_ARP_CACHE_MAX, NET_ARP_CACHE_MIN,
    NET_DNS_CACHE_MAX, NET_DNS_CACHE_MIN, NET_MAX_SOCKETS_MAX, NET_MAX_SOCKETS_MIN,
    NET_OOO_SEG_LIMIT_MAX, NET_OOO_SEG_LIMIT_MIN, NET_RX_BATCH_LIMIT_MAX, NET_RX_BATCH_LIMIT_MIN,
    NET_TCP_RX_BUF_MAX, NET_TCP_RX_BUF_MIN, NET_TCP_TX_BUF_MAX, NET_TCP_TX_BUF_MIN,
    NET_UDP_RX_BUF_MAX, NET_UDP_RX_BUF_MIN, NET_VPP_RING_SLOTS_MAX, NET_VPP_RING_SLOTS_MIN,
    SCHED_GRACE_WINDOW_NS_MAX, SCHED_GRACE_WINDOW_NS_MIN, SCHED_MAX_TASKS_MAX,
    SCHED_MAX_TASKS_MIN, SCHED_MAX_THREADS_MAX, SCHED_MAX_THREADS_MIN,
    SCHED_MIN_GRANULARITY_US_MAX, SCHED_MIN_GRANULARITY_US_MIN, SCHED_RT_BANDWIDTH_PCT_MAX,
    SCHED_RT_BANDWIDTH_PCT_MIN, SCHED_RUNQUEUE_DEPTH_LIMIT_MAX, SCHED_RUNQUEUE_DEPTH_LIMIT_MIN,
    SCHED_TIMESLICE_US_MAX, SCHED_TIMESLICE_US_MIN, SCHED_WAKEUP_LATENCY_US_MAX,
    SCHED_WAKEUP_LATENCY_US_MIN, SYSCONFIG_ABI_VERSION, SYSCONFIG_MAGIC,
    SYSCONFIG_MAX_RAM_BUDGET_PCT, SYSCONFIG_MIN_SYSTEM_RAM_BYTES, SysConfigBlob, SysConfigError,
};

impl SysConfigBlob {
    pub const fn validate_bounds(&self) -> Result<(), SysConfigError> {
        self.validate_bounds_with_release(!cfg!(debug_assertions))
    }

    pub const fn validate_bounds_with_release(
        &self,
        release_build: bool,
    ) -> Result<(), SysConfigError> {
        if !bytes_eq_8(&self.header.magic, &SYSCONFIG_MAGIC) {
            return Err(SysConfigError::InvalidMagic);
        }
        if self.header.abi_version != SYSCONFIG_ABI_VERSION {
            return Err(SysConfigError::UnsupportedAbiVersion);
        }
        if self.header.struct_size as usize != core::mem::size_of::<Self>() {
            return Err(SysConfigError::InvalidStructSize);
        }
        if !is_zero_8(&self._tail_pad)
            || !is_zero_2(&self.net._pad)
            || self.mm._pad0 != 0
            || !is_zero_2(&self.sched._pad)
            || !is_zero_2(&self.fs._pad)
            || !is_zero_2(&self.security._pad0)
        {
            return Err(SysConfigError::DirtyPadding);
        }

        if let Err(e) = self.validate_security_with_release(release_build) {
            return Err(e);
        }
        if let Err(e) = self.validate_net_bounds() {
            return Err(e);
        }
        if let Err(e) = self.validate_mm_bounds() {
            return Err(e);
        }
        if let Err(e) = self.validate_sched_bounds() {
            return Err(e);
        }
        self.validate_fs_bounds()
    }

    const fn validate_net_bounds(&self) -> Result<(), SysConfigError> {
        if self.net.vpp_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("net.vpp_enabled"));
        }
        if self.net.tcp_ecn_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("net.tcp_ecn_enabled"));
        }
        if self.net.max_sockets < NET_MAX_SOCKETS_MIN || self.net.max_sockets > NET_MAX_SOCKETS_MAX {
            return Err(SysConfigError::OutOfBounds("net.max_sockets"));
        }
        if self.net.tcp_rx_buf_bytes < NET_TCP_RX_BUF_MIN || self.net.tcp_rx_buf_bytes > NET_TCP_RX_BUF_MAX {
            return Err(SysConfigError::OutOfBounds("net.tcp_rx_buf_bytes"));
        }
        if self.net.tcp_tx_buf_bytes < NET_TCP_TX_BUF_MIN || self.net.tcp_tx_buf_bytes > NET_TCP_TX_BUF_MAX {
            return Err(SysConfigError::OutOfBounds("net.tcp_tx_buf_bytes"));
        }
        if self.net.rx_batch_limit < NET_RX_BATCH_LIMIT_MIN || self.net.rx_batch_limit > NET_RX_BATCH_LIMIT_MAX {
            return Err(SysConfigError::OutOfBounds("net.rx_batch_limit"));
        }
        if self.net.ooo_seg_limit < NET_OOO_SEG_LIMIT_MIN || self.net.ooo_seg_limit > NET_OOO_SEG_LIMIT_MAX {
            return Err(SysConfigError::OutOfBounds("net.ooo_seg_limit"));
        }
        if self.net.udp_rx_buf_bytes < NET_UDP_RX_BUF_MIN || self.net.udp_rx_buf_bytes > NET_UDP_RX_BUF_MAX {
            return Err(SysConfigError::OutOfBounds("net.udp_rx_buf_bytes"));
        }
        if self.net.arp_cache_entries < NET_ARP_CACHE_MIN || self.net.arp_cache_entries > NET_ARP_CACHE_MAX {
            return Err(SysConfigError::OutOfBounds("net.arp_cache_entries"));
        }
        if self.net.dns_cache_entries < NET_DNS_CACHE_MIN || self.net.dns_cache_entries > NET_DNS_CACHE_MAX {
            return Err(SysConfigError::OutOfBounds("net.dns_cache_entries"));
        }
        if self.net.vpp_ring_slots < NET_VPP_RING_SLOTS_MIN || self.net.vpp_ring_slots > NET_VPP_RING_SLOTS_MAX {
            return Err(SysConfigError::OutOfBounds("net.vpp_ring_slots"));
        }
        Ok(())
    }

    const fn validate_mm_bounds(&self) -> Result<(), SysConfigError> {
        if self.mm.zram_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("mm.zram_enabled"));
        }
        if self.mm.hugepages_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("mm.hugepages_enabled"));
        }
        if self.mm.oom_kill_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("mm.oom_kill_enabled"));
        }
        if self.mm.mmap_min_addr > MM_MMAP_MIN_ADDR_MAX {
            return Err(SysConfigError::OutOfBounds("mm.mmap_min_addr"));
        }
        if self.mm.zram_max_pct > MM_ZRAM_MAX_PCT_MAX {
            return Err(SysConfigError::OutOfBounds("mm.zram_max_pct"));
        }
        if self.mm.zram_enabled == 1 && self.mm.zram_max_pct < MM_ZRAM_MAX_PCT_ENABLED_MIN {
            return Err(SysConfigError::OutOfBounds("mm.zram_max_pct"));
        }
        if self.mm.swap_batch_kb < MM_SWAP_BATCH_KB_MIN || self.mm.swap_batch_kb > MM_SWAP_BATCH_KB_MAX {
            return Err(SysConfigError::OutOfBounds("mm.swap_batch_kb"));
        }
        if self.mm.user_stack_kb < MM_USER_STACK_KB_MIN || self.mm.user_stack_kb > MM_USER_STACK_KB_MAX {
            return Err(SysConfigError::OutOfBounds("mm.user_stack_kb"));
        }
        if self.mm.kernel_stack_kb < MM_KERNEL_STACK_KB_MIN || self.mm.kernel_stack_kb > MM_KERNEL_STACK_KB_MAX {
            return Err(SysConfigError::OutOfBounds("mm.kernel_stack_kb"));
        }
        if self.mm.max_vmo_count < MM_MAX_VMO_COUNT_MIN || self.mm.max_vmo_count > MM_MAX_VMO_COUNT_MAX {
            return Err(SysConfigError::OutOfBounds("mm.max_vmo_count"));
        }
        if self.mm.reclaim_watermark_pct < MM_RECLAIM_WATERMARK_PCT_MIN || self.mm.reclaim_watermark_pct > MM_RECLAIM_WATERMARK_PCT_MAX {
            return Err(SysConfigError::OutOfBounds("mm.reclaim_watermark_pct"));
        }
        if self.mm.dirty_ratio_pct < MM_DIRTY_RATIO_PCT_MIN || self.mm.dirty_ratio_pct > MM_DIRTY_RATIO_PCT_MAX {
            return Err(SysConfigError::OutOfBounds("mm.dirty_ratio_pct"));
        }
        if self.mm.page_alloc_reserve_kb < MM_PAGE_ALLOC_RESERVE_KB_MIN || self.mm.page_alloc_reserve_kb > MM_PAGE_ALLOC_RESERVE_KB_MAX {
            return Err(SysConfigError::OutOfBounds("mm.page_alloc_reserve_kb"));
        }
        Ok(())
    }

    const fn validate_sched_bounds(&self) -> Result<(), SysConfigError> {
        if self.sched.preempt_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("sched.preempt_enabled"));
        }
        if self.sched.idle_halt_enabled > 1 {
            return Err(SysConfigError::InvalidBoolean("sched.idle_halt_enabled"));
        }
        if self.sched.grace_window_ns < SCHED_GRACE_WINDOW_NS_MIN || self.sched.grace_window_ns > SCHED_GRACE_WINDOW_NS_MAX {
            return Err(SysConfigError::OutOfBounds("sched.grace_window_ns"));
        }
        if self.sched.max_threads < SCHED_MAX_THREADS_MIN || self.sched.max_threads > SCHED_MAX_THREADS_MAX {
            return Err(SysConfigError::OutOfBounds("sched.max_threads"));
        }
        if self.sched.max_tasks < SCHED_MAX_TASKS_MIN || self.sched.max_tasks > SCHED_MAX_TASKS_MAX {
            return Err(SysConfigError::OutOfBounds("sched.max_tasks"));
        }
        if self.sched.max_threads < self.sched.max_tasks {
            return Err(SysConfigError::RelationalInvariant("sched.max_threads < sched.max_tasks"));
        }
        if self.sched.timeslice_us < SCHED_TIMESLICE_US_MIN || self.sched.timeslice_us > SCHED_TIMESLICE_US_MAX {
            return Err(SysConfigError::OutOfBounds("sched.timeslice_us"));
        }
        if self.sched.min_granularity_us < SCHED_MIN_GRANULARITY_US_MIN || self.sched.min_granularity_us > SCHED_MIN_GRANULARITY_US_MAX {
            return Err(SysConfigError::OutOfBounds("sched.min_granularity_us"));
        }
        if self.sched.min_granularity_us > self.sched.timeslice_us {
            return Err(SysConfigError::RelationalInvariant("sched.min_granularity_us > sched.timeslice_us"));
        }
        if self.sched.wakeup_latency_us < SCHED_WAKEUP_LATENCY_US_MIN || self.sched.wakeup_latency_us > SCHED_WAKEUP_LATENCY_US_MAX {
            return Err(SysConfigError::OutOfBounds("sched.wakeup_latency_us"));
        }
        if self.sched.runqueue_depth_limit < SCHED_RUNQUEUE_DEPTH_LIMIT_MIN || self.sched.runqueue_depth_limit > SCHED_RUNQUEUE_DEPTH_LIMIT_MAX {
            return Err(SysConfigError::OutOfBounds("sched.runqueue_depth_limit"));
        }
        if self.sched.rt_bandwidth_pct < SCHED_RT_BANDWIDTH_PCT_MIN || self.sched.rt_bandwidth_pct > SCHED_RT_BANDWIDTH_PCT_MAX {
            return Err(SysConfigError::OutOfBounds("sched.rt_bandwidth_pct"));
        }
        Ok(())
    }

    const fn validate_fs_bounds(&self) -> Result<(), SysConfigError> {
        if self.fs.max_open_fds < FS_MAX_OPEN_FDS_MIN || self.fs.max_open_fds > FS_MAX_OPEN_FDS_MAX {
            return Err(SysConfigError::OutOfBounds("fs.max_open_fds"));
        }
        if self.fs.dcache_entries < FS_DCACHE_ENTRIES_MIN || self.fs.dcache_entries > FS_DCACHE_ENTRIES_MAX {
            return Err(SysConfigError::OutOfBounds("fs.dcache_entries"));
        }
        if self.fs.page_cache_mb < FS_PAGE_CACHE_MB_MIN || self.fs.page_cache_mb > FS_PAGE_CACHE_MB_MAX {
            return Err(SysConfigError::OutOfBounds("fs.page_cache_mb"));
        }
        if self.fs.inode_cache_entries < FS_INODE_CACHE_ENTRIES_MIN || self.fs.inode_cache_entries > FS_INODE_CACHE_ENTRIES_MAX {
            return Err(SysConfigError::OutOfBounds("fs.inode_cache_entries"));
        }
        if self.fs.journal_buffer_kb < FS_JOURNAL_BUFFER_KB_MIN || self.fs.journal_buffer_kb > FS_JOURNAL_BUFFER_KB_MAX {
            return Err(SysConfigError::OutOfBounds("fs.journal_buffer_kb"));
        }
        if self.fs.readahead_kb < FS_READAHEAD_KB_MIN || self.fs.readahead_kb > FS_READAHEAD_KB_MAX {
            return Err(SysConfigError::OutOfBounds("fs.readahead_kb"));
        }
        if self.fs.max_mounts < FS_MAX_MOUNTS_MIN || self.fs.max_mounts > FS_MAX_MOUNTS_MAX {
            return Err(SysConfigError::OutOfBounds("fs.max_mounts"));
        }
        Ok(())
    }

    pub const fn validate_bounds_and_ram(&self, ram_bytes: u64) -> Result<(), SysConfigError> {
        self.validate_bounds_and_ram_with_release(ram_bytes, !cfg!(debug_assertions))
    }

    pub const fn validate_bounds_and_ram_with_release(
        &self,
        ram_bytes: u64,
        release_build: bool,
    ) -> Result<(), SysConfigError> {
        if let Err(e) = self.validate_bounds_with_release(release_build) {
            return Err(e);
        }
        if ram_bytes < SYSCONFIG_MIN_SYSTEM_RAM_BYTES {
            return Err(SysConfigError::InsufficientSystemRam);
        }
        let estimated = self.estimate_ram_bytes();
        if self.header.estimated_ram_bytes != estimated {
            return Err(SysConfigError::HeaderRamMismatch);
        }
        if self.header.min_ram_bytes < estimated {
            return Err(SysConfigError::HeaderRamMismatch);
        }
        if ram_bytes < self.header.min_ram_bytes {
            return Err(SysConfigError::RamOversubscription);
        }
        let max_budget = (ram_bytes / 100).saturating_mul(SYSCONFIG_MAX_RAM_BUDGET_PCT);
        if estimated > max_budget {
            return Err(SysConfigError::RamOversubscription);
        }
        if (self.mm.user_stack_kb as u64).saturating_mul(1024) > ram_bytes / 16 {
            return Err(SysConfigError::RamOversubscription);
        }
        Ok(())
    }
}

const fn bytes_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    let mut i = 0;
    while i < 8 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn is_zero_8(a: &[u8; 8]) -> bool {
    let mut i = 0;
    while i < 8 {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

const fn is_zero_2(a: &[u8; 2]) -> bool {
    a[0] == 0 && a[1] == 0
}
