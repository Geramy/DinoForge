use super::hooks::{SYSCONFIG_LIVE, live_slabs_active, system_ram_bytes};
use core::sync::atomic::Ordering;

/// Derives live [`kernel_net::sockets::NetSlabLimits`] from active `SysConfig` hooks.
pub fn current_net_slab_limits() -> kernel_net::sockets::NetSlabLimits {
    if !live_slabs_active() {
        return kernel_net::sockets::NetSlabLimits::default_kernel();
    }
    let ecn = SYSCONFIG_LIVE.tcp_ecn_enabled.load(Ordering::Acquire);
    let mut timer_cfg = kernel_net::tcp_udp::TcpTimerConfig::default_kernel();
    timer_cfg.ecn_enabled = ecn;
    kernel_net::sockets::NetSlabLimits {
        max_sockets: SYSCONFIG_LIVE.max_sockets.load(Ordering::Acquire) as usize,
        rx_buf_size: SYSCONFIG_LIVE.tcp_rx_buf_bytes.load(Ordering::Acquire) as usize,
        tx_buf_size: SYSCONFIG_LIVE.tcp_tx_buf_bytes.load(Ordering::Acquire) as usize,
        rx_batch_limit: SYSCONFIG_LIVE.rx_batch_limit.load(Ordering::Acquire) as usize,
        ooo_seg_limit: SYSCONFIG_LIVE.ooo_seg_limit.load(Ordering::Acquire) as usize,
        udp_rx_buf_size: SYSCONFIG_LIVE.udp_rx_buf_bytes.load(Ordering::Acquire) as usize,
        tcp_ecn_enabled: ecn,
        timer_cfg,
    }
}

/// Returns the live ARP cache table capacity from `SysConfig`.
pub fn current_arp_cache_limit() -> usize {
    if !live_slabs_active() {
        return kernel_net::eth_arp::DEFAULT_ARP_CACHE_ENTRIES;
    }
    (SYSCONFIG_LIVE.arp_cache_entries.load(Ordering::Acquire) as usize).clamp(8, 8192)
}

/// Returns `(max_unix_sockets, max_eventfds, max_epolls)` scaled from active `SysConfig`.
pub fn current_ipc_limits() -> (usize, usize, usize) {
    if !live_slabs_active() {
        return (256, 256, 128);
    }
    let open_fds = SYSCONFIG_LIVE.max_open_fds.load(Ordering::Acquire) as usize;
    let unix_cap = (open_fds / 4).clamp(128, 16_384);
    let eventfd_cap = (open_fds / 4).clamp(128, 16_384);
    let epoll_cap = (open_fds / 8).clamp(64, 8_192);
    (unix_cap, eventfd_cap, epoll_cap)
}

/// Returns the demand-paged user stack page count for `page_size` bytes.
pub fn current_user_stack_pages(page_size: usize) -> usize {
    if !live_slabs_active() {
        return 2048;
    }
    let ps = page_size.max(4096);
    let kb = SYSCONFIG_LIVE.user_stack_kb.load(Ordering::Acquire).max(64) as usize;
    kb.saturating_mul(1024).div_ceil(ps).clamp(16, 16_384)
}

/// Returns the per-address-space VMA ceiling scaled from `SysConfig`.
pub fn current_max_demand_vmas() -> usize {
    if !live_slabs_active() {
        return 65_536;
    }
    (SYSCONFIG_LIVE.max_vmo_count.load(Ordering::Acquire) as usize)
        .saturating_mul(16)
        .clamp(256, 1_048_576)
}

/// Returns the live `DinoZRam` percentage cap, swap batch, and bypass policy from `SysConfig`.
pub fn current_zram_policy() -> crate::mm::zram::ZramPolicy {
    if !live_slabs_active() {
        return crate::mm::zram::ZramPolicy::default_unbounded();
    }
    let enabled = SYSCONFIG_LIVE.zram_enabled.load(Ordering::Acquire);
    let max_pct = SYSCONFIG_LIVE.zram_max_pct.load(Ordering::Acquire).min(60);
    let ram = system_ram_bytes();
    let max_bytes = ((ram as u128).saturating_mul(max_pct as u128) / 100) as usize;
    let batch_kb = SYSCONFIG_LIVE.swap_batch_kb.load(Ordering::Acquire).max(4) as usize;
    let swap_batch_pages = batch_kb
        .saturating_mul(1024)
        .div_ceil(crate::mm::zram::ZRAM_PAGE_SIZE)
        .max(1);
    crate::mm::zram::ZramPolicy {
        enabled,
        max_bytes,
        max_pct,
        swap_batch_pages,
        max_compressed_bytes: crate::mm::zram::ZRAM_MAX_COMPRESSED_BYTES,
    }
}

/// Synchronizes all unlocked live kernel subsystems with the active `SysConfig` RCU epoch.
pub fn sync_live_subsystems() {
    if let Some(mut st) = crate::state::SYSCALL_STATE.try_lock() {
        st.sync_net_slabs_from_sysconfig();
    }
    if let Some(mut sched) = crate::state::SCHEDULER.try_lock() {
        sched.sync_from_sysconfig();
    }
    crate::syscall::ipc::try_sync_ipc_slabs_from_sysconfig();
}
