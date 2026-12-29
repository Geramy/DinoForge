//! Heap-allocated capability table, per-process capability tracking, and bounded IPC channels.
//!
//! All tables initialize lazily via `const fn new()` with empty `Vec`/`VecDeque` storage so
//! kernel `.bss` stays tiny while supporting `>= 1024` capabilities and `>= 256` 4 KiB channels.

mod channel;
pub use channel::{ChannelError, ChannelTable};

use alloc::vec::Vec;
use kernel_hal::HalError;
use runtime_abi::syscall::{CapId, DeviceId, MAX_SCM_RIGHTS};
pub use runtime_abi::syscall::CapRights;

pub const MAX_CAPS: usize = 1024;
pub const MAX_CHANNELS: usize = 256;
pub const CHANNEL_QUEUE_LEN: usize = 16;
pub const CHANNEL_MAX_MSG_BYTES: usize = 4096;
pub const CHANNEL_MAX_CAPS: usize = MAX_SCM_RIGHTS;
pub const MAX_CAP_PATH_LEN: usize = 256;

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
        slot_idx: u32,
        proto: u32, // 6 = TCP, 17 = UDP
        dst_ip: [u8; 4],
        dst_port: u16,
        connected: bool,
    },
    UnixSocket {
        sock_id: u32,
        flags: u32,
    },
    Fence {
        value: u64,
    },
    CoreLease {
        core_id: usize,
        nohz_full: bool,
    },
    File {
        name: [u8; MAX_CAP_PATH_LEN],
        name_len: u16,
        flags: u32,
        offset: u64,
    },
    Memfd {
        vmo_key: u64,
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
    EventFd {
        efd_id: u32,
    },
    EpollFd {
        ep_id: u32,
        flags: u32,
    },
    PtyMaster {
        pty_id: u32,
    },
    PtySlave {
        pty_id: u32,
    },
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapEntry {
    pub object: CapObject,
    pub rights: CapRights,
    pub fd_flags: u32,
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
pub(super) const fn next_gen_id(curr: u16) -> u16 {
    let next = curr.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Heap-backed capability table (`const fn new()` -> zero `.bss` footprint).
pub struct CapTable {
    slots: Vec<CapSlot>,
}

impl Default for CapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTable {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn insert(&mut self, object: CapObject, rights: CapRights) -> Option<CapId> {
        self.insert_with_flags(object, rights, 0)
    }

    pub fn insert_with_flags(
        &mut self,
        object: CapObject,
        rights: CapRights,
        fd_flags: u32,
    ) -> Option<CapId> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.entry.is_none() {
                slot.entry = Some(CapEntry {
                    object,
                    rights,
                    fd_flags,
                });
                return Some(encode_cap_id(idx, slot.gen_id));
            }
        }
        if self.slots.len() >= MAX_CAPS {
            return None;
        }
        let idx = self.slots.len();
        let mut slot = CapSlot::empty();
        slot.entry = Some(CapEntry {
            object,
            rights,
            fd_flags,
        });
        let gen_id = slot.gen_id;
        self.slots.push(slot);
        Some(encode_cap_id(idx, gen_id))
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

    pub fn get_any(&self, id: CapId) -> Option<&CapEntry> {
        self.get(id, CapRights::NONE)
    }

    pub fn get_any_mut(&mut self, id: CapId) -> Option<&mut CapEntry> {
        self.get_mut(id, CapRights::NONE)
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
        self.insert_with_flags(entry.object, reduced_rights, entry.fd_flags)
            .ok_or(HalError::Exhausted)
    }

    /// Records an externally issued `CapId` slot index/generation in this per-process table.
    pub fn install_mirror(&mut self, id: CapId, entry: CapEntry) -> bool {
        let (idx, gen_id) = decode_cap_id(id);
        if idx >= MAX_CAPS {
            return false;
        }
        while self.slots.len() <= idx {
            self.slots.push(CapSlot::empty());
        }
        self.slots[idx] = CapSlot {
            gen_id,
            entry: Some(entry),
        };
        true
    }

    /// Drains all active capability entries (used when tearing down a process).
    pub fn drain_all(&mut self) -> Vec<(CapId, CapEntry)> {
        let mut out = Vec::new();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(entry) = slot.entry.take() {
                let id = encode_cap_id(idx, slot.gen_id);
                slot.gen_id = next_gen_id(slot.gen_id);
                out.push((id, entry));
            }
        }
        out
    }

    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.entry.is_some()).count()
    }
}

