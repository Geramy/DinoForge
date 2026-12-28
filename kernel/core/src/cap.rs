use kernel_hal::HalError;
use runtime_abi::syscall::{CapId, CapRights, DeviceId, Errno};

pub const MAX_CAPS: usize = 64;
pub const MAX_CHANNELS: usize = 32;
pub const CHANNEL_QUEUE_LEN: usize = 16;
pub const CHANNEL_MAX_MSG_BYTES: usize = 256;
pub const CHANNEL_MAX_CAPS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapObject {
    Vmo {
        phys_base: u64,
        size_bytes: u64,
    },
    DmaMapping {
        vmo_phys: u64,
        size_bytes: u64,
        device_id: DeviceId,
        dev_iova: u64,
        access: u32,
        path_kind: u32,
    },
    Socket {
        proto: u32, // 6 = TCP, 17 = UDP
        dst_ip: [u8; 4],
        dst_port: u16,
        connected: bool,
    },
    Fence {
        value: u64,
    },
    CoreLease {
        core_id: usize,
        nohz_full: bool,
    },
    File {
        name: [u8; 48],
        name_len: u8,
        flags: u32,
        offset: u64,
    },
    PipeRead {
        pipe_id: u32,
    },
    PipeWrite {
        pipe_id: u32,
    },
    Channel {
        channel_id: u32,
    },
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapEntry {
    pub object: CapObject,
    pub rights: CapRights,
}

/// Slot inside [`CapTable`] pairing a 16-bit ABA-resistant generation counter with an optional
/// capability entry.
#[derive(Debug, Clone, Copy)]
pub struct CapSlot {
    pub gen_id: u16,
    pub entry: Option<CapEntry>,
}

impl CapSlot {
    const fn empty() -> Self {
        Self {
            gen_id: 1,
            entry: None,
        }
    }
}

#[inline]
pub const fn encode_cap_id(slot_idx: usize, gen_id: u16) -> CapId {
    CapId(((gen_id as u32) << 16) | ((slot_idx as u32) & 0xFFFF))
}

#[inline]
pub const fn decode_cap_id(id: CapId) -> (usize, u16) {
    let idx = (id.0 & 0xFFFF) as usize;
    let gen_id = (id.0 >> 16) as u16;
    (idx, gen_id)
}

#[inline]
const fn next_gen_id(curr: u16) -> u16 {
    let next = curr.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

pub struct CapTable {
    slots: [CapSlot; MAX_CAPS],
}

impl CapTable {
    pub const fn new() -> Self {
        Self {
            slots: [CapSlot::empty(); MAX_CAPS],
        }
    }

    pub fn insert(&mut self, object: CapObject, rights: CapRights) -> Option<CapId> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.entry.is_none() {
                slot.entry = Some(CapEntry { object, rights });
                return Some(encode_cap_id(idx, slot.gen_id));
            }
        }
        None
    }

    pub fn get(&self, id: CapId, required: CapRights) -> Option<&CapEntry> {
        let (idx, gen_id) = decode_cap_id(id);
        let slot = self.slots.get(idx)?;
        if slot.gen_id != gen_id {
            return None;
        }
        let entry = slot.entry.as_ref()?;
        if entry.rights.contains(required) {
            Some(entry)
        } else {
            None
        }
    }

    pub fn get_mut(&mut self, id: CapId, required: CapRights) -> Option<&mut CapEntry> {
        let (idx, gen_id) = decode_cap_id(id);
        let slot = self.slots.get_mut(idx)?;
        if slot.gen_id != gen_id {
            return None;
        }
        let entry = slot.entry.as_mut()?;
        if entry.rights.contains(required) {
            Some(entry)
        } else {
            None
        }
    }

    pub fn remove(&mut self, id: CapId) -> Option<CapEntry> {
        let (idx, gen_id) = decode_cap_id(id);
        let slot = self.slots.get_mut(idx)?;
        if slot.gen_id != gen_id {
            return None;
        }
        let removed = slot.entry.take()?;
        slot.gen_id = next_gen_id(slot.gen_id);
        Some(removed)
    }

    /// Duplicates capability `id` with attenuated rights (`reduced_rights`).
    ///
    /// Strictly enforces monotonic attenuation: `reduced_rights` MUST be a subset of the
    /// source capability's rights (can only narrow rights, never escalate).
    pub fn duplicate(&mut self, id: CapId, reduced_rights: CapRights) -> Result<CapId, HalError> {
        let (idx, gen_id) = decode_cap_id(id);
        let slot = self.slots.get(idx).ok_or(HalError::NotMapped)?;
        if slot.gen_id != gen_id {
            return Err(HalError::NotMapped);
        }
        let entry = slot.entry.ok_or(HalError::NotMapped)?;
        if !entry.rights.contains(reduced_rights) {
            return Err(HalError::Unsupported);
        }
        self.insert(entry.object, reduced_rights)
            .ok_or(HalError::Exhausted)
    }

    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.entry.is_some()).count()
    }
}

/// Errors produced by bounded kernel IPC [`ChannelTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    InvalidChannel,
    PeerClosed,
    QueueFull,
    Empty,
    MessageTooLarge,
    TooManyCaps,
    TableFull,
}

impl ChannelError {
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::InvalidChannel => Errno::BadCap,
            Self::PeerClosed => Errno::NoEnt,
            Self::QueueFull | Self::Empty => Errno::Again,
            Self::MessageTooLarge | Self::TooManyCaps => Errno::Inval,
            Self::TableFull => Errno::NoMem,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChannelMessage {
    data: [u8; CHANNEL_MAX_MSG_BYTES],
    len: u16,
    caps: [CapId; CHANNEL_MAX_CAPS],
    cap_count: u8,
}

impl ChannelMessage {
    const fn empty() -> Self {
        Self {
            data: [0u8; CHANNEL_MAX_MSG_BYTES],
            len: 0,
            caps: [CapId(0); CHANNEL_MAX_CAPS],
            cap_count: 0,
        }
    }
}

struct ChannelSlot {
    gen_id: u16,
    /// `2` = both endpoints open, `1` = one endpoint closed (peer closed), `0` = free slot.
    open_endpoints: u8,
    head: u8,
    tail: u8,
    len: u8,
    queue: [ChannelMessage; CHANNEL_QUEUE_LEN],
}

impl ChannelSlot {
    const fn empty() -> Self {
        Self {
            gen_id: 1,
            open_endpoints: 0,
            head: 0,
            tail: 0,
            len: 0,
            queue: [ChannelMessage::empty(); CHANNEL_QUEUE_LEN],
        }
    }
}

#[inline]
const fn encode_channel_id(slot_idx: usize, gen_id: u16) -> u32 {
    ((gen_id as u32) << 16) | ((slot_idx as u32) & 0xFFFF)
}

#[inline]
const fn decode_channel_id(ch: u32) -> (usize, u16) {
    ((ch & 0xFFFF) as usize, (ch >> 16) as u16)
}

/// Bounded kernel IPC channel table supporting up to `MAX_CHANNELS` (32) concurrent channels,
/// each with a 16-message ring queue carrying up to 256 bytes and 4 transferred `CapId`s.
pub struct ChannelTable {
    channels: [ChannelSlot; MAX_CHANNELS],
}

impl ChannelTable {
    pub const fn new() -> Self {
        Self {
            channels: [const { ChannelSlot::empty() }; MAX_CHANNELS],
        }
    }

    /// Creates a new IPC channel with two open endpoints and returns its generation-tagged ID.
    pub fn create_channel(&mut self) -> Result<u32, ChannelError> {
        for (idx, slot) in self.channels.iter_mut().enumerate() {
            if slot.open_endpoints == 0 {
                slot.open_endpoints = 2;
                slot.head = 0;
                slot.tail = 0;
                slot.len = 0;
                return Ok(encode_channel_id(idx, slot.gen_id));
            }
        }
        Err(ChannelError::TableFull)
    }

    /// Enqueues a message (`<= 256` bytes) and up to 4 transferred capabilities into `ch`.
    pub fn send(&mut self, ch: u32, msg: &[u8], caps: &[CapId]) -> Result<(), ChannelError> {
        if msg.len() > CHANNEL_MAX_MSG_BYTES {
            return Err(ChannelError::MessageTooLarge);
        }
        if caps.len() > CHANNEL_MAX_CAPS {
            return Err(ChannelError::TooManyCaps);
        }
        let (idx, gen_id) = decode_channel_id(ch);
        let slot = self
            .channels
            .get_mut(idx)
            .ok_or(ChannelError::InvalidChannel)?;
        if slot.gen_id != gen_id || slot.open_endpoints == 0 {
            return Err(ChannelError::InvalidChannel);
        }
        if slot.open_endpoints < 2 {
            return Err(ChannelError::PeerClosed);
        }
        if (slot.len as usize) >= CHANNEL_QUEUE_LEN {
            return Err(ChannelError::QueueFull);
        }

        let entry = &mut slot.queue[slot.tail as usize];
        entry.data[..msg.len()].copy_from_slice(msg);
        entry.len = msg.len() as u16;
        for (i, &c) in caps.iter().enumerate() {
            entry.caps[i] = c;
        }
        entry.cap_count = caps.len() as u8;

        slot.tail = ((slot.tail as usize + 1) % CHANNEL_QUEUE_LEN) as u8;
        slot.len += 1;
        Ok(())
    }

    /// Dequeues the oldest message from `ch` into `out_msg` and `out_caps`, returning
    /// `(bytes_written, caps_written)`. Remaining queued messages are still drained even
    /// after one peer closes; once empty, returns `Err(ChannelError::PeerClosed)`.
    pub fn recv(
        &mut self,
        ch: u32,
        out_msg: &mut [u8],
        out_caps: &mut [CapId],
    ) -> Result<(usize, usize), ChannelError> {
        let (idx, gen_id) = decode_channel_id(ch);
        let slot = self
            .channels
            .get_mut(idx)
            .ok_or(ChannelError::InvalidChannel)?;
        if slot.gen_id != gen_id || slot.open_endpoints == 0 {
            return Err(ChannelError::InvalidChannel);
        }
        if slot.len == 0 {
            return if slot.open_endpoints < 2 {
                Err(ChannelError::PeerClosed)
            } else {
                Err(ChannelError::Empty)
            };
        }

        let entry = &slot.queue[slot.head as usize];
        let msg_len = entry.len as usize;
        let cap_count = entry.cap_count as usize;
        if out_msg.len() < msg_len {
            return Err(ChannelError::MessageTooLarge);
        }
        if out_caps.len() < cap_count {
            return Err(ChannelError::TooManyCaps);
        }

        out_msg[..msg_len].copy_from_slice(&entry.data[..msg_len]);
        out_caps[..cap_count].copy_from_slice(&entry.caps[..cap_count]);

        slot.head = ((slot.head as usize + 1) % CHANNEL_QUEUE_LEN) as u8;
        slot.len -= 1;
        Ok((msg_len, cap_count))
    }

    /// Closes one endpoint of `ch`. The first close marks the channel as peer-closed
    /// (preventing further sends while allowing the receiver to drain buffered messages);
    /// closing the second endpoint reclaims the slot and bumps its generation counter.
    pub fn close(&mut self, ch: u32) -> Result<(), ChannelError> {
        let (idx, gen_id) = decode_channel_id(ch);
        let slot = self
            .channels
            .get_mut(idx)
            .ok_or(ChannelError::InvalidChannel)?;
        if slot.gen_id != gen_id || slot.open_endpoints == 0 {
            return Err(ChannelError::InvalidChannel);
        }
        slot.open_endpoints -= 1;
        if slot.open_endpoints == 0 {
            slot.head = 0;
            slot.tail = 0;
            slot.len = 0;
            slot.gen_id = next_gen_id(slot.gen_id);
        }
        Ok(())
    }

    pub fn is_peer_closed(&self, ch: u32) -> bool {
        let (idx, gen_id) = decode_channel_id(ch);
        match self.channels.get(idx) {
            Some(slot) if slot.gen_id == gen_id => slot.open_endpoints == 1,
            _ => true,
        }
    }

    pub fn pending_count(&self, ch: u32) -> usize {
        let (idx, gen_id) = decode_channel_id(ch);
        match self.channels.get(idx) {
            Some(slot) if slot.gen_id == gen_id && slot.open_endpoints > 0 => slot.len as usize,
            _ => 0,
        }
    }

    pub fn active_count(&self) -> usize {
        self.channels.iter().filter(|s| s.open_endpoints > 0).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    #[test]
    fn cap_table_generation_prevents_aba_collisions() {
        let mut tbl = CapTable::new();
        let id1 = tbl
            .insert(
                CapObject::Vmo {
                    phys_base: 0x1000,
                    size_bytes: 4096,
                },
                CapRights(CapRights::READ.0 | CapRights::WRITE.0),
            )
            .unwrap();
        assert_eq!(decode_cap_id(id1), (0, 1));
        assert!(tbl.get(id1, CapRights::READ).is_some());

        // Revoke slot 0 -> generation advances from 1 to 2.
        assert!(tbl.remove(id1).is_some());
        assert!(tbl.get(id1, CapRights::READ).is_none());
        assert!(tbl.remove(id1).is_none());

        // Reinsert into slot 0 -> same slot index (0), new generation (2).
        let id2 = tbl
            .insert(
                CapObject::Vmo {
                    phys_base: 0x2000,
                    size_bytes: 8192,
                },
                CapRights::READ,
            )
            .unwrap();
        assert_eq!(decode_cap_id(id2), (0, 2));
        assert_ne!(id1, id2);

        // Stale id1 MUST fail get/get_mut/remove/duplicate (no ABA!).
        assert!(tbl.get(id1, CapRights::READ).is_none());
        assert!(tbl.get_mut(id1, CapRights::READ).is_none());
        assert!(tbl.remove(id1).is_none());
        assert_eq!(tbl.duplicate(id1, CapRights::READ), Err(HalError::NotMapped));

        // Fresh id2 succeeds and points to the new object.
        let e = tbl.get(id2, CapRights::READ).unwrap();
        assert_eq!(
            e.object,
            CapObject::Vmo {
                phys_base: 0x2000,
                size_bytes: 8192,
            }
        );
    }

    #[test]
    fn cap_duplicate_attenuates_and_forbids_escalation() {
        let mut tbl = CapTable::new();
        let rw = tbl
            .insert(
                CapObject::Fence { value: 7 },
                CapRights(CapRights::READ.0 | CapRights::WRITE.0),
            )
            .unwrap();

        // Narrowing READ|WRITE -> READ succeeds.
        let ro = tbl.duplicate(rw, CapRights::READ).unwrap();
        assert_ne!(rw, ro);
        assert!(tbl.get(ro, CapRights::READ).is_some());
        assert!(tbl.get(ro, CapRights::WRITE).is_none());

        // Escalating READ -> READ|WRITE fails!
        assert_eq!(
            tbl.duplicate(ro, CapRights(CapRights::READ.0 | CapRights::WRITE.0)),
            Err(HalError::Unsupported)
        );
        // Escalating READ|WRITE -> DMA fails!
        assert_eq!(tbl.duplicate(rw, CapRights::DMA), Err(HalError::Unsupported));
        // Narrowing to NONE succeeds.
        let none_cap = tbl.duplicate(ro, CapRights::NONE).unwrap();
        assert!(tbl.get(none_cap, CapRights::NONE).is_some());
        assert!(tbl.get(none_cap, CapRights::READ).is_none());
    }

    #[test]
    fn channel_table_ring_caps_and_peer_closed() {
        let mut table = Box::new(ChannelTable::new());
        let ch = table.create_channel().unwrap();
        assert_eq!(table.active_count(), 1);
        assert!(!table.is_peer_closed(ch));

        let mut out_buf = [0u8; CHANNEL_MAX_MSG_BYTES];
        let mut out_caps = [CapId(0); CHANNEL_MAX_CAPS];

        // Empty channel returns Empty.
        assert_eq!(
            table.recv(ch, &mut out_buf, &mut out_caps),
            Err(ChannelError::Empty)
        );

        // Oversized payload / caps rejected cleanly.
        let big = [0u8; CHANNEL_MAX_MSG_BYTES + 1];
        assert_eq!(table.send(ch, &big, &[]), Err(ChannelError::MessageTooLarge));
        let many_caps = [CapId(1); CHANNEL_MAX_CAPS + 1];
        assert_eq!(table.send(ch, b"hi", &many_caps), Err(ChannelError::TooManyCaps));

        // Fill all 16 slots of the bounded ring queue.
        for i in 0..CHANNEL_QUEUE_LEN {
            let msg = [i as u8; 8];
            let caps = [CapId(100 + i as u32), CapId(200 + i as u32)];
            table.send(ch, &msg, &caps).unwrap();
        }
        assert_eq!(table.pending_count(ch), CHANNEL_QUEUE_LEN);
        assert_eq!(table.send(ch, b"overflow", &[]), Err(ChannelError::QueueFull));

        // Drain 15 messages and verify exact FIFO ordering + transferred CapIds.
        for i in 0..(CHANNEL_QUEUE_LEN - 1) {
            let (mlen, clen) = table.recv(ch, &mut out_buf, &mut out_caps).unwrap();
            assert_eq!(mlen, 8);
            assert_eq!(clen, 2);
            assert_eq!(&out_buf[..8], &[i as u8; 8]);
            assert_eq!(out_caps[0], CapId(100 + i as u32));
            assert_eq!(out_caps[1], CapId(200 + i as u32));
        }

        // Peer closes one endpoint while 1 message is still buffered.
        table.close(ch).unwrap();
        assert!(table.is_peer_closed(ch));

        // Sending to peer-closed channel MUST fail with PeerClosed.
        assert_eq!(table.send(ch, b"late", &[]), Err(ChannelError::PeerClosed));

        // Receiver still drains the final buffered message first...
        let (mlen, clen) = table.recv(ch, &mut out_buf, &mut out_caps).unwrap();
        assert_eq!(mlen, 8);
        assert_eq!(clen, 2);
        assert_eq!(&out_buf[..8], &[(CHANNEL_QUEUE_LEN - 1) as u8; 8]);

        // ...and then sees PeerClosed!
        assert_eq!(
            table.recv(ch, &mut out_buf, &mut out_caps),
            Err(ChannelError::PeerClosed)
        );

        // Second close reclaims the slot and bumps generation so stale `ch` is invalid.
        table.close(ch).unwrap();
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.close(ch), Err(ChannelError::InvalidChannel));

        let ch2 = table.create_channel().unwrap();
        assert_ne!(ch, ch2, "reused channel slot must have bumped generation");
    }
}
