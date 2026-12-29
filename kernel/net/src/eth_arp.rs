//! Layer-2 Ethernet II framing (802.1Q VLAN aware) and ARP cache / resolver.

extern crate alloc;

use alloc::vec::Vec;

pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const ETH_TYPE_VLAN: u16 = 0x8100;
pub const ETH_BROADCAST: [u8; 6] = [0xFF; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
    pub vlan_id: Option<u16>,
    pub payload_offset: usize,
}

impl EthHeader {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        if frame.len() < 14 {
            return None;
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&frame[0..6]);
        src.copy_from_slice(&frame[6..12]);
        let mut et = u16::from_be_bytes([frame[12], frame[13]]);
        let mut vlan_id = None;
        let mut payload_offset = 14usize;

        if et == ETH_TYPE_VLAN && frame.len() >= 18 {
            let tci = u16::from_be_bytes([frame[14], frame[15]]);
            vlan_id = Some(tci & 0x0FFF);
            et = u16::from_be_bytes([frame[16], frame[17]]);
            payload_offset = 18;
        }

        Some(Self {
            dst,
            src,
            ethertype: et,
            vlan_id,
            payload_offset,
        })
    }

    pub fn write(dst: [u8; 6], src: [u8; 6], ethertype: u16, out: &mut [u8]) -> Option<usize> {
        if out.len() < 14 {
            return None;
        }
        out[0..6].copy_from_slice(&dst);
        out[6..12].copy_from_slice(&src);
        out[12..14].copy_from_slice(&ethertype.to_be_bytes());
        Some(14)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ArpPacket {
    pub op: u16, // 1 = Request, 2 = Reply
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

impl ArpPacket {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 28 {
            return None;
        }
        out[0..2].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
        out[2..4].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        out[4] = 6; // HLEN
        out[5] = 4; // PLEN
        out[6..8].copy_from_slice(&self.op.to_be_bytes());
        out[8..14].copy_from_slice(&self.sender_mac);
        out[14..18].copy_from_slice(&self.sender_ip);
        out[18..24].copy_from_slice(&self.target_mac);
        out[24..28].copy_from_slice(&self.target_ip);
        Some(28)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 28 || u16::from_be_bytes([data[0], data[1]]) != 1 {
            return None;
        }
        let mut sender_mac = [0u8; 6];
        let mut sender_ip = [0u8; 4];
        let mut target_mac = [0u8; 6];
        let mut target_ip = [0u8; 4];
        sender_mac.copy_from_slice(&data[8..14]);
        sender_ip.copy_from_slice(&data[14..18]);
        target_mac.copy_from_slice(&data[18..24]);
        target_ip.copy_from_slice(&data[24..28]);
        Some(Self {
            op: u16::from_be_bytes([data[6], data[7]]),
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }
}

pub const DEFAULT_ARP_CACHE_ENTRIES: usize = 32;

#[derive(Clone, Copy)]
struct ArpEntry {
    ip: [u8; 4],
    mac: [u8; 6],
}

pub struct ArpTable {
    entries: Vec<ArpEntry>,
    max_entries: usize,
    evict_cursor: usize,
}

impl ArpTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            max_entries: DEFAULT_ARP_CACHE_ENTRIES,
            evict_cursor: 0,
        }
    }

    pub fn set_max_entries(&mut self, max_entries: usize) {
        let clamped = max_entries.clamp(8, 8192);
        self.max_entries = clamped;
        if self.entries.len() > clamped {
            self.entries.truncate(clamped);
            self.evict_cursor %= clamped;
        }
    }

    #[inline]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for e in self.entries.iter_mut() {
            if e.ip == ip {
                e.mac = mac;
                return;
            }
        }
        let cap = self.max_entries.max(1);
        if self.entries.len() < cap {
            self.entries.push(ArpEntry { ip, mac });
        } else {
            let idx = self.evict_cursor % cap;
            self.entries[idx] = ArpEntry { ip, mac };
            self.evict_cursor = (idx + 1) % cap;
        }
    }

    pub fn lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.entries
            .iter()
            .find(|e| e.ip == ip)
            .map(|e| e.mac)
    }
}

impl Default for ArpTable {
    fn default() -> Self {
        Self::new()
    }
}
