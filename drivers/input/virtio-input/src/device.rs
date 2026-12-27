//! Modern VirtIO 1.0+ PCI MMIO Input hardware leaf (`eventq` queue 0).

use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw, VirtQueueMem, VirtioPciTransport};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};

use crate::evdev::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_RIGHT, DecodedInputEvent, EV_ABS, EV_KEY, EV_REL, EV_SYN,
    KEY_BACKSPACE, KEY_ENTER, REL_X, REL_Y, VirtioInputEvent, evdev_key_to_ascii, is_shift_key,
    scale_abs_coord,
};

const VRING_DESC_F_WRITE: u16 = 2;
const QUEUE_SIZE: u16 = 64;

#[repr(C)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE as usize],
}

#[repr(C)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE as usize],
}

/// Modern VirtIO 1.0+ PCI MMIO Input hardware leaf (`eventq` queue 0, 64 × 8-byte buffers).
pub struct VirtioInputHw {
    event_q: VirtQueueMem,
    buf_virt: u64,
    avail_idx: u16,
    last_used_idx: u16,
    shift_down: bool,
    cursor_x: u32,
    cursor_y: u32,
}

impl DriverMeta for VirtioInputHw {
    const NAME: &'static str = "virtio-input";
    const KIND: DriverKind = DriverKind::Input;
}

impl PciDriverHw for VirtioInputHw {
    const VENDOR_ID: u16 = 0x1AF4;
    const DEVICE_IDS: &'static [u16] = &[0x1052];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let transport = VirtioPciTransport::probe(ctx)?;
        let _neg = transport.reset_and_negotiate(0)?;

        // VirtIO-Input queue 0 = eventq
        let event_q = transport.setup_queue(0, QUEUE_SIZE, ctx.hhdm_offset, ctx.alloc)?;

        // Allocate one 4 KiB DMA page for 64 × 8-byte VirtioInputEvent slots (512 bytes total)
        let buf_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let buf_virt = ctx.hhdm_offset + buf_phys;
        unsafe { core::ptr::write_bytes(buf_virt as *mut u8, 0, 4096) };

        let ev_size = size_of::<VirtioInputEvent>();
        unsafe {
            let descs = core::slice::from_raw_parts_mut(
                event_q.desc_virt as *mut VirtqDesc,
                QUEUE_SIZE as usize,
            );
            let avail = &mut *(event_q.avail_virt as *mut VirtqAvail);
            for i in 0..(QUEUE_SIZE as usize) {
                descs[i] = VirtqDesc {
                    addr: buf_phys + (i * ev_size) as u64,
                    len: ev_size as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                };
                core::ptr::write_volatile(&mut avail.ring[i], i as u16);
            }
            fence(Ordering::Release);
            core::ptr::write_volatile(&mut avail.idx, QUEUE_SIZE);
        }

        transport.set_driver_ok();

        // Notify device on queue 0 that all eventq descriptors are available
        fence(Ordering::SeqCst);
        MmioRegion::new(event_q.notify_virt).write16(0, 0);

        Ok(Self {
            event_q,
            buf_virt,
            avail_idx: QUEUE_SIZE,
            last_used_idx: 0,
            shift_down: false,
            cursor_x: 640,
            cursor_y: 400,
        })
    }
}

impl VirtioInputHw {
    /// Polls `eventq` for the next completed `VirtioInputEvent`, immediately re-posting
    /// its descriptor to the available ring and notifying the device.
    pub fn poll_event(&mut self) -> Option<VirtioInputEvent> {
        unsafe {
            let used = &*(self.event_q.used_virt as *const VirtqUsed);
            if core::ptr::read_volatile(&used.idx) == self.last_used_idx {
                return None;
            }
            fence(Ordering::Acquire);
            let slot = (self.last_used_idx % QUEUE_SIZE) as usize;
            let elem = core::ptr::read_volatile(&used.ring[slot]);
            self.last_used_idx = self.last_used_idx.wrapping_add(1);

            let desc_id = (elem.id as usize) % (QUEUE_SIZE as usize);
            let ev_ptr = (self.buf_virt as *const VirtioInputEvent).add(desc_id);
            let ev = core::ptr::read_volatile(ev_ptr);

            // Immediately re-post descriptor to available ring and notify queue 0
            let avail = &mut *(self.event_q.avail_virt as *mut VirtqAvail);
            let avail_slot = (self.avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[avail_slot], desc_id as u16);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.avail_idx);
            fence(Ordering::SeqCst);
            MmioRegion::new(self.event_q.notify_virt).write16(0, 0);

            Some(ev)
        }
    }

    /// Stateless decoder mapping a single raw `VirtioInputEvent` into a `DecodedInputEvent`.
    pub fn decode_event(
        ev: VirtioInputEvent,
        screen_w: u32,
        screen_h: u32,
        shift: bool,
    ) -> Option<DecodedInputEvent> {
        match ev.ev_type {
            EV_KEY => match ev.code {
                BTN_LEFT => Some(DecodedInputEvent::MouseButton {
                    left: true,
                    pressed: ev.value != 0,
                }),
                BTN_RIGHT => Some(DecodedInputEvent::MouseButton {
                    left: false,
                    pressed: ev.value != 0,
                }),
                _ if ev.value > 0 => match ev.code {
                    KEY_ENTER => Some(DecodedInputEvent::KeyEnter),
                    KEY_BACKSPACE => Some(DecodedInputEvent::KeyBackspace),
                    other => evdev_key_to_ascii(other, shift).map(DecodedInputEvent::KeyChar),
                },
                _ => None,
            },
            EV_ABS => match ev.code {
                ABS_X => Some(DecodedInputEvent::MouseMoveAbs {
                    x: scale_abs_coord(ev.value, screen_w),
                    y: 0,
                }),
                ABS_Y => Some(DecodedInputEvent::MouseMoveAbs {
                    x: 0,
                    y: scale_abs_coord(ev.value, screen_h),
                }),
                _ => None,
            },
            _ => None,
        }
    }

    /// Stateful helper that drains `eventq`, skips `EV_SYN` / shift bookkeeping, handles BOTH
    /// `EV_ABS` (tablet/touch) and `EV_REL` (mouse), and coalesces bursts of motion events so
    /// the cursor tracks instantaneously with zero lag.
    pub fn poll_decoded(&mut self, screen_w: u32, screen_h: u32) -> Option<DecodedInputEvent> {
        let mut pending_move = false;
        for _ in 0..QUEUE_SIZE {
            let Some(ev) = self.poll_event() else {
                break;
            };
            match ev.ev_type {
                EV_SYN => {
                    if pending_move {
                        return Some(DecodedInputEvent::MouseMoveAbs {
                            x: self.cursor_x,
                            y: self.cursor_y,
                        });
                    }
                    continue;
                }
                EV_ABS => match ev.code {
                    ABS_X => {
                        self.cursor_x = scale_abs_coord(ev.value, screen_w);
                        pending_move = true;
                    }
                    ABS_Y => {
                        self.cursor_y = scale_abs_coord(ev.value, screen_h);
                        pending_move = true;
                    }
                    _ => {}
                },
                EV_REL => match ev.code {
                    REL_X => {
                        let nx = (self.cursor_x as i64 + ev.value as i64)
                            .clamp(0, screen_w.saturating_sub(1) as i64);
                        self.cursor_x = nx as u32;
                        pending_move = true;
                    }
                    REL_Y => {
                        let ny = (self.cursor_y as i64 + ev.value as i64)
                            .clamp(0, screen_h.saturating_sub(1) as i64);
                        self.cursor_y = ny as u32;
                        pending_move = true;
                    }
                    _ => {}
                },
                EV_KEY => {
                    if is_shift_key(ev.code) {
                        self.shift_down = ev.value != 0;
                        continue;
                    }
                    if let Some(decoded) =
                        Self::decode_event(ev, screen_w, screen_h, self.shift_down)
                    {
                        return Some(decoded);
                    }
                }
                _ => {}
            }
        }
        if pending_move {
            Some(DecodedInputEvent::MouseMoveAbs {
                x: self.cursor_x,
                y: self.cursor_y,
            })
        } else {
            None
        }
    }
}
