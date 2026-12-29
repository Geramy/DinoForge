//! VPP packet slot representation, LPM route table, and vector processing counters.

pub const VECTOR_SIZE: usize = 64;
/// Full 1518B+ Ethernet / VLAN / Jumbo-headroom packet slot capacity (raised from 128B -> 2048B).
pub const MAX_PKT_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pending,
    Drop,
    RoutePool(u16),
    RateLimited,
    ShortMessage,
    ArpHandled,
    IcmpLocal,
}

#[derive(Clone, Copy)]
pub struct PacketSlot {
    pub data: [u8; MAX_PKT_BYTES],
    pub len: u16,
    pub l3_off: u16,
    pub l4_off: u16,
    pub payload_off: u16,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub next_hop_if: u16,
    pub verdict: Verdict,
    pub route_key: u64,
}

impl PacketSlot {
    pub const fn empty() -> Self {
        Self {
            data: [0; MAX_PKT_BYTES],
            len: 0,
            l3_off: 0,
            l4_off: 0,
            payload_off: 0,
            dst_ip: 0,
            dst_port: 0,
            proto: 0,
            next_hop_if: 0,
            verdict: Verdict::Pending,
            route_key: 0,
        }
    }

    /// Populates a `PacketSlot` in place from a raw Ethernet frame slice without allocating
    /// a temporary `PacketSlot` on the stack.
    pub fn load_from_slice(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > MAX_PKT_BYTES {
            return false;
        }
        self.data[..frame.len()].copy_from_slice(frame);
        self.len = frame.len() as u16;
        self.l3_off = 0;
        self.l4_off = 0;
        self.payload_off = 0;
        self.dst_ip = 0;
        self.dst_port = 0;
        self.proto = 0;
        self.next_hop_if = 0;
        self.verdict = Verdict::Pending;
        self.route_key = 0;
        true
    }

    /// Returns the valid frame bytes stored in this slot.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(MAX_PKT_BYTES)]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RouteEntry {
    pub prefix: u32,
    pub mask: u32,
    pub out_if: u16,
}

pub struct VppRouteTable {
    entries: [Option<RouteEntry>; 16],
    count: usize,
}

impl VppRouteTable {
    pub const fn new() -> Self {
        Self {
            entries: [None; 16],
            count: 0,
        }
    }

    pub fn add_route(&mut self, prefix: u32, prefix_len: u8, out_if: u16) {
        if self.count >= self.entries.len() {
            return;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len.min(32))
        };
        self.entries[self.count] = Some(RouteEntry {
            prefix: prefix & mask,
            mask,
            out_if,
        });
        self.count += 1;
    }

    #[inline]
    pub fn lookup(&self, ip: u32) -> Option<u16> {
        let mut best_mask = 0u32;
        let mut best_if: Option<u16> = None;
        for entry in self.entries[..self.count].iter().flatten() {
            if (ip & entry.mask) == entry.prefix && (best_if.is_none() || entry.mask >= best_mask)
            {
                best_mask = entry.mask;
                best_if = Some(entry.out_if);
            }
        }
        best_if
    }

    /// Iterates over installed LPM route entries (used by `offload_compiler` to program NIC L3 hardware).
    pub fn entries(&self) -> impl Iterator<Item = &RouteEntry> {
        self.entries[..self.count].iter().flatten()
    }
}

impl Default for VppRouteTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VppStats {
    pub total_packets: u32,
    pub routed_pool: u32,
    pub dropped_l7: u32,
    pub rate_limited: u32,
    pub short_messages: u32,
    pub rewritten_fields: u32,
    pub arp_packets: u32,
    pub icmp_packets: u32,
    pub tcp_packets: u32,
    pub udp_packets: u32,
    pub tx_forwarded: u32,
}
