use alloc::collections::VecDeque;
use alloc::vec::Vec;
use runtime_abi::syscall::{CapId, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, Errno};

use super::{
    CHANNEL_MAX_CAPS, CHANNEL_MAX_MSG_BYTES, CHANNEL_QUEUE_LEN, MAX_CHANNELS, next_gen_id,
};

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

struct ChannelMessage {
    data: Vec<u8>,
    caps: Vec<CapId>,
}

struct ChannelSlot {
    gen_id: u16,
    /// `>= 2` = both sides open, `1` = one side closed (peer closed), `0` = free slot.
    open_endpoints: u16,
    queue: VecDeque<ChannelMessage>,
}

impl ChannelSlot {
    const fn empty() -> Self {
        Self {
            gen_id: 1,
            open_endpoints: 0,
            queue: VecDeque::new(),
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

/// Heap-backed kernel IPC channel table supporting up to `MAX_CHANNELS` (256) concurrent channels,
/// each with a 16-message ring queue carrying up to 4096 bytes and 16 transferred `CapId`s.
pub struct ChannelTable {
    channels: Vec<ChannelSlot>,
}

impl Default for ChannelTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelTable {
    pub const fn new() -> Self {
        Self {
            channels: Vec::new(),
        }
    }

    /// Creates a new IPC channel with two open endpoints and returns its generation-tagged ID.
    pub fn create_channel(&mut self) -> Result<u32, ChannelError> {
        for (idx, slot) in self.channels.iter_mut().enumerate() {
            if slot.open_endpoints == 0 {
                slot.open_endpoints = 2;
                slot.queue.clear();
                return Ok(encode_channel_id(idx, slot.gen_id));
            }
        }
        if self.channels.len() >= MAX_CHANNELS {
            return Err(ChannelError::TableFull);
        }
        let idx = self.channels.len();
        let mut slot = ChannelSlot::empty();
        slot.open_endpoints = 2;
        let gen_id = slot.gen_id;
        self.channels.push(slot);
        Ok(encode_channel_id(idx, gen_id))
    }

    /// Increments open endpoint reference count when duplicating/transferring a channel handle.
    pub fn retain(&mut self, ch: u32) -> Result<(), ChannelError> {
        let (idx, gen_id) = decode_channel_id(ch);
        let slot = self
            .channels
            .get_mut(idx)
            .ok_or(ChannelError::InvalidChannel)?;
        if slot.gen_id != gen_id || slot.open_endpoints == 0 {
            return Err(ChannelError::InvalidChannel);
        }
        slot.open_endpoints = slot.open_endpoints.saturating_add(1);
        Ok(())
    }

    /// Enqueues a message (`<= 4096` bytes) and up to 16 transferred capabilities into `ch`.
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
        if slot.queue.len() >= CHANNEL_QUEUE_LEN {
            return Err(ChannelError::QueueFull);
        }

        slot.queue.push_back(ChannelMessage {
            data: msg.to_vec(),
            caps: caps.to_vec(),
        });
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
        let Some(front) = slot.queue.front() else {
            return if slot.open_endpoints < 2 {
                Err(ChannelError::PeerClosed)
            } else {
                Err(ChannelError::Empty)
            };
        };

        let msg_len = front.data.len();
        let cap_count = front.caps.len();
        if out_msg.len() < msg_len {
            return Err(ChannelError::MessageTooLarge);
        }
        if out_caps.len() < cap_count {
            return Err(ChannelError::TooManyCaps);
        }

        let entry = slot.queue.pop_front().unwrap();
        out_msg[..msg_len].copy_from_slice(&entry.data);
        out_caps[..cap_count].copy_from_slice(&entry.caps);
        Ok((msg_len, cap_count))
    }

    /// Closes one endpoint of `ch`. The first close marks the channel as peer-closed
    /// (preventing further sends while allowing the receiver to drain buffered messages);
    /// closing the final endpoint reclaims the slot and bumps its generation counter.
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
            slot.queue.clear();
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
            Some(slot) if slot.gen_id == gen_id && slot.open_endpoints > 0 => slot.queue.len(),
            _ => 0,
        }
    }

    pub fn poll_events(&self, ch: u32) -> u32 {
        let (idx, gen_id) = decode_channel_id(ch);
        let Some(slot) = self.channels.get(idx) else {
            return EPOLLERR;
        };
        if slot.gen_id != gen_id || slot.open_endpoints == 0 {
            return EPOLLERR;
        }
        let mut ev = 0u32;
        if !slot.queue.is_empty() {
            ev |= EPOLLIN;
        }
        if slot.open_endpoints < 2 {
            ev |= EPOLLHUP;
        } else if slot.queue.len() < CHANNEL_QUEUE_LEN {
            ev |= EPOLLOUT;
        }
        ev
    }

    pub fn active_count(&self) -> usize {
        self.channels.iter().filter(|s| s.open_endpoints > 0).count()
    }
}

