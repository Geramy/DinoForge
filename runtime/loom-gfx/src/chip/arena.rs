//! Compact internal/external linear bump arena providing real non-null `LoomBuf` slices.

use super::{CHIP_SCRATCH_BYTES, ChipMemory, LoomBuf, MAX_CHIP_BUFFERS, MemoryUse};
use core::ptr;

#[repr(C, align(64))]
pub(crate) struct ChipArena {
    scratch: [u8; CHIP_SCRATCH_BYTES],
    ext_ptr: *mut u8,
    ext_len: usize,
    ext_iova_base: u64,
    cursor: usize,
    next_handle: u32,
    next_dev_addr: u64,
    buffers: [LoomBuf; MAX_CHIP_BUFFERS],
}

impl ChipArena {
    pub(crate) const fn new(dev_addr_base: u64) -> Self {
        Self {
            scratch: [0u8; CHIP_SCRATCH_BYTES],
            ext_ptr: ptr::null_mut(),
            ext_len: 0,
            ext_iova_base: 0,
            cursor: 0,
            next_handle: 1,
            next_dev_addr: dev_addr_base,
            buffers: [LoomBuf::EMPTY; MAX_CHIP_BUFFERS],
        }
    }

    pub(crate) fn attach_external(&mut self, ptr: *mut u8, len: usize, iova_base: u64) {
        self.ext_ptr = ptr;
        self.ext_len = len;
        self.ext_iova_base = iova_base;
        self.cursor = 0;
    }

    pub(crate) fn alloc(&mut self, bytes: usize, align: usize, usage: MemoryUse) -> ChipMemory {
        let req = bytes.max(64);
        let aligned_req = (req + 63) & !63;
        let dev_aligned = (req + (align - 1)) & !(align - 1);

        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);

        let (base_ptr, capacity, use_ext) = if !self.ext_ptr.is_null() && self.ext_len > 0 {
            (self.ext_ptr, self.ext_len, true)
        } else {
            (self.scratch.as_mut_ptr(), CHIP_SCRATCH_BYTES, false)
        };

        let aligned_cur = (self.cursor + 63) & !63;
        let (data_ptr, buf_off, dev_addr) = if aligned_cur + aligned_req <= capacity {
            let off = aligned_cur;
            self.cursor = off + aligned_req;
            let pa = if use_ext && self.ext_iova_base != 0 {
                self.ext_iova_base + (off as u64)
            } else {
                let a = self.next_dev_addr;
                self.next_dev_addr += dev_aligned.max(align) as u64;
                a
            };
            (unsafe { base_ptr.add(off) }, off, pa)
        } else {
            let a = self.next_dev_addr;
            self.next_dev_addr += dev_aligned.max(align) as u64;
            (ptr::null_mut(), usize::MAX, a)
        };

        for slot in self.buffers.iter_mut() {
            if !slot.in_use {
                *slot = LoomBuf {
                    handle,
                    offset: buf_off,
                    bytes: dev_aligned,
                    device_addr: dev_addr,
                    usage,
                    in_use: true,
                };
                break;
            }
        }

        ChipMemory {
            data: data_ptr,
            bytes: dev_aligned,
            device_addr: dev_addr,
            handle,
        }
    }

    pub(crate) fn free(&mut self, mem: ChipMemory) {
        let mut freed_end = None;
        for slot in self.buffers.iter_mut() {
            if slot.in_use && slot.handle == mem.handle {
                if slot.offset != usize::MAX {
                    let aligned_len = (slot.bytes.min(CHIP_SCRATCH_BYTES) + 63) & !63;
                    if slot.offset + aligned_len == self.cursor {
                        freed_end = Some(slot.offset);
                    }
                }
                *slot = LoomBuf::EMPTY;
                break;
            }
        }
        if let Some(new_cur) = freed_end {
            self.cursor = new_cur;
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.buffers.iter().filter(|b| b.in_use).count()
    }
}
