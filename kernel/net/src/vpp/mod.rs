//! Vector Packet Processing (VPP) batched graph engine for DinoForgeOS.
//!
//! Processes vectors of up to 64 full-MTU (2048B) packets per graph node
//! (`eth-input -> ipv4-lpm -> FlexibleOffloadFabric -> l4-parse (ARP/ICMP/TCP/UDP) ->
//! protocol-studio-l7 -> tx-burst`) for L1 I-cache locality and compile-time SIMD tuning.

mod graph;
mod packet;
mod synthetic;

pub use graph::{process_live_nic_burst, process_vector};
pub use packet::{MAX_PKT_BYTES, PacketSlot, RouteEntry, VECTOR_SIZE, Verdict, VppRouteTable, VppStats};
pub use synthetic::{build_test_icmp_packet, build_test_tcp_packet, build_test_udp_packet};
