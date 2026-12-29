//! Live VPP packet burst runtime, interrupt-driven NIC wakeups (`KernelIrqWakeSink`),
//! non-blocking sockets, DHCP/ARP/ICMP/TCP/DNS engines, and socket syscalls.

use core::sync::atomic::Ordering;

mod dns_icmp;
mod loopback_irq;
mod protocols;
mod socket_connect;
mod socket_ctrl;
mod socket_io;
mod zc;
mod zc_test;

pub use loopback_irq::{
    KernelIrqWakeSink, handle_nic_irq, register_net_poll_ops, test_seed_net_arp,
};
pub(crate) use loopback_irq::{poll_net_nonblocking, try_poll_net_socket};
pub use protocols::{net_slab_telemetry, pump_live_vpp_burst, pump_live_vpp_burst_on_nic};
pub(crate) use protocols::{
    handle_net_dhcp, handle_net_dns_lookup, handle_net_info, handle_net_ping,
    handle_net_tcp_exchange, handle_vpp_stats,
};
pub(crate) use socket_connect::{handle_net_connect, handle_net_socket};
pub(crate) use socket_ctrl::{
    close_inet_socket, handle_net_close, net_socket_recv_bytes, net_socket_send_bytes,
    set_inet_socket_nonblocking,
};
pub(crate) use socket_io::{
    handle_net_recv, handle_net_send, net_socket_sendfile_bytes, net_socket_tx_free,
};
pub(crate) use zc::try_handle_tx_cow_fault_locked;
pub use zc::{
    KernelZcIommu, KernelZcIrqWakeSink, ZcNetRuntime, handle_zc_nic_irq_targeted,
    has_zc_net_channel, install_zc_virtio_net, try_handle_tx_cow_fault, zc_channel_stats,
    zc_poll_rx_hds_page_flip, zc_reclaim_tx_completions, zc_register_vpp_flow,
    zc_submit_tx_cow_pin,
};
pub use zc_test::{
    clear_zc_net_for_test, init_zc_virtio_net_detached, zc_authorize_dma_for_test,
    zc_inject_rx_frame_for_test, zc_mark_tx_done_for_test,
};

/// Returns the per-syscall network I/O chunk ceiling driven by live `SysConfig` socket buffers.
pub fn net_io_chunk_limit() -> u64 {
    if !crate::sysconfig_rt::live_slabs_active() {
        return 65_536;
    }
    let hooks = crate::sysconfig_rt::live_hooks();
    let rx = hooks.tcp_rx_buf_bytes.load(Ordering::Acquire) as u64;
    let tx = hooks.tcp_tx_buf_bytes.load(Ordering::Acquire) as u64;
    rx.max(tx).clamp(65_536, 16 * 1024 * 1024)
}

/// Returns the zero-copy-capable network I/O chunk ceiling (`>= 4 MiB` up to `16 MiB`).
pub fn zc_net_io_chunk_limit() -> u64 {
    net_io_chunk_limit().max(4 * 1024 * 1024)
}

