//! Apple Silicon ASC RTKit v12 Mailbox & AGX Firmware DMA Command Queue Submission.
//!
//! Apple Silicon GPUs are driven through an ARM64 System Coprocessor (ASC) running RTKit v12
//! firmware over a 128-bit memory-mapped mailbox (`A2I` AP->ASC, `I2A` ASC->AP) plus
//! DMA-backed shared-memory work rings (`AgxWorkQueueEntry`) synchronized via atomic hardware
//! `AgxStamp`s and `I2A` completion notifications.


mod boot;
mod msg;
pub use msg::*;

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    self, RtkitMailbox, 
};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// ASC RTKit v12 mailbox + DMA-backed AGX work submission ring + bidirectional RTKit state machine.
pub struct AscRtkitChannel {
    /// Shared Apple Silicon ASC/AKF RTKit mailbox transport from `kernel_driver_kit::rtkit_crtp`.
    pub(super) core_mailbox: RtkitMailbox,
    /// Read-only MMIO mirror used by immutable `&self` stamp-polling helpers.
    pub(super) mailbox_mmio: Option<MmioRegion>,
    /// Physical address of the 16-entry (1024-byte) DMA work queue ring (`0` if unbound).
    pub(super) dma_ring_phys: u64,
    /// Host/kernel virtual address of the DMA work queue ring (`0` if unbound).
    pub(super) dma_ring_va: u64,
    /// Physical address of the shared hardware completion stamp memory (`0` if unbound).
    pub(super) stamp_phys: u64,
    /// Host/kernel virtual address of the shared hardware completion stamp memory (`0` if unbound).
    pub(super) stamp_va: u64,
    /// Physical addresses of allocated RTKit system telemetry buffers (`crashlog`, `syslog`, `ioreport`).
    pub crashlog_phys: u64,
    pub syslog_phys: u64,
    pub ioreport_phys: u64,
    /// Most recently enqueued work descriptor (also written to DMA RAM when bound).
    pub(super) last_entry: Option<AgxWorkQueueEntry>,
    pub(super) write_idx: usize,
    pub(super) completed_stamp: AtomicU64,
    pub(super) next_stamp: u64,
    pub(super) booted: bool,
    pub(super) state: RtkitState,
    pub(super) protocol_version: u16,
    pub(super) epmap_bitmap: u64,
    pub(super) started_endpoints_mask: u64,
    pub(super) init_data: Option<AgxInitData>,
    pub(super) tx_log: [RtkitMsg; RTKIT_TX_LOG_DEPTH],
    pub(super) tx_count: usize,
}

impl AscRtkitChannel {
    pub const fn new(mailbox_virt: Option<u64>) -> Self {
        Self {
            core_mailbox: RtkitMailbox::from_optional_mmio(mailbox_virt),
            mailbox_mmio: match mailbox_virt {
                Some(va) => Some(MmioRegion::new(va)),
                None => None,
            },
            dma_ring_phys: 0,
            dma_ring_va: 0,
            stamp_phys: 0,
            stamp_va: 0,
            crashlog_phys: 0,
            syslog_phys: 0,
            ioreport_phys: 0,
            last_entry: None,
            write_idx: 0,
            completed_stamp: AtomicU64::new(0),
            next_stamp: 1,
            booted: false,
            state: RtkitState::Reset,
            protocol_version: 0,
            epmap_bitmap: 0,
            started_endpoints_mask: 0,
            init_data: None,
            tx_log: [RtkitMsg { msg0: 0, msg1: 0 }; RTKIT_TX_LOG_DEPTH],
            tx_count: 0,
        }
    }

    pub const fn core_mailbox(&self) -> &RtkitMailbox {
        &self.core_mailbox
    }

    pub fn core_mailbox_mut(&mut self) -> &mut RtkitMailbox {
        &mut self.core_mailbox
    }

    /// Binds a real DMA-backed work queue ring and completion stamp buffer.
    pub fn bind_dma_ring(
        &mut self,
        ring_phys: PhysAddr,
        ring_va: u64,
        stamp_phys: PhysAddr,
        stamp_va: u64,
    ) {
        self.dma_ring_phys = ring_phys.as_u64();
        self.dma_ring_va = ring_va;
        self.stamp_phys = stamp_phys.as_u64();
        self.stamp_va = stamp_va;
        if ring_va != 0 {
            unsafe {
                core::ptr::write_bytes(ring_va as *mut u8, 0, AGX_RING_DEPTH * size_of::<AgxWorkQueueEntry>());
            }
        }
        if stamp_va != 0 {
            unsafe {
                core::ptr::write_volatile(stamp_va as *mut u64, 0u64);
            }
        }
        fence(Ordering::Release);
    }

    /// Allocates a 4 KiB DMA work-queue ring page and a 4 KiB stamp page from `alloc`.
    pub fn bind_dma_from_allocator<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<(PhysAddr, PhysAddr), HalError> {
        let ring_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let stamp_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ring_va = hhdm_offset.wrapping_add(ring_pa.as_u64());
        let stamp_va = hhdm_offset.wrapping_add(stamp_pa.as_u64());
        self.bind_dma_ring(ring_pa, ring_va, stamp_pa, stamp_va);
        Ok((ring_pa, stamp_pa))
    }

    pub const fn dma_ring_phys(&self) -> PhysAddr {
        PhysAddr::new(self.dma_ring_phys)
    }

    pub const fn stamp_phys(&self) -> PhysAddr {
        PhysAddr::new(self.stamp_phys)
    }

    pub const fn init_data(&self) -> Option<&AgxInitData> {
        self.init_data.as_ref()
    }

    pub const fn epmap_bitmap(&self) -> u64 {
        self.epmap_bitmap
    }

    pub const fn state(&self) -> RtkitState {
        self.state
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn is_booted(&self) -> bool {
        self.booted
    }

    pub const fn is_endpoint_started(&self, ep: RtkitEndpoint) -> bool {
        let bit = ep.as_u8() as u32;
        if bit >= 64 {
            return false;
        }
        (self.started_endpoints_mask & (1u64 << bit)) != 0
    }

    pub const fn tx_count(&self) -> usize {
        self.tx_count
    }

    pub fn tx_history(&self) -> &[RtkitMsg] {
        let n = if self.tx_count < RTKIT_TX_LOG_DEPTH {
            self.tx_count
        } else {
            RTKIT_TX_LOG_DEPTH
        };
        &self.tx_log[..n]
    }

    pub fn send_msg(&mut self, msg: RtkitMsg) {
        let _ = self.core_mailbox.send(msg.to_core(), 100_000);
        let slot = self.tx_count % RTKIT_TX_LOG_DEPTH;
        self.tx_log[slot] = msg;
        self.tx_count = self.tx_count.wrapping_add(1);
    }

    /// Attempts to read one 128-bit message from the ASC -> AP (`I2A`) mailbox FIFO.
    pub fn try_recv_msg(&self) -> Option<RtkitMsg> {
        let mbox = self.mailbox_mmio?;
        let ctrl = mbox.read32(rtkit_crtp::I2A_CONTROL);
        if (ctrl & rtkit_crtp::CTRL_EMPTY) != 0 {
            return None;
        }
        fence(Ordering::Acquire);
        let msg0 = mbox.read64_lo_hi(rtkit_crtp::I2A_RECV0);
        let msg1 = mbox.read64_lo_hi(rtkit_crtp::I2A_RECV1);
        Some(RtkitMsg { msg0, msg1 })
    }

    fn try_recv_core(&mut self) -> Option<RtkitMsg> {
        self.core_mailbox.try_recv().map(RtkitMsg::from_core)
    }

    /// Allocates the next monotonically increasing AGX hardware stamp value.
    pub fn alloc_stamp(&mut self) -> u64 {
        let stamp = self.next_stamp;
        self.next_stamp = self.next_stamp.saturating_add(1);
        stamp
    }

    /// Computes the per-queue hardware stamp GPUVA in TTB1 space.
    #[inline]
    pub const fn stamp_gpuva_for_queue(queue_id: u16) -> u64 {
        0x0010_0000_0000 + ((queue_id as u64) << 14)
    }

    /// Submits a typed AGX work queue entry (`ComputeCdm`, `VertexTa`, or `Fragment3d`) into the
    /// DMA-backed work queue ring (when bound) and rings the `AgxFirmware` (`0x20`) RTKit doorbell.
    pub fn enqueue_work_typed(
        &mut self,
        queue_id: u16,
        kind: AgxWorkQueueKind,
        cmd_gpuva: u64,
        cmd_len: u32,
        stamp_value: u64,
    ) -> Result<(), HalError> {
        if !self.booted {
            self.boot_rtkit_handshake()?;
        }
        let slot = self.write_idx % AGX_RING_DEPTH;
        let entry = AgxWorkQueueEntry {
            queue_id,
            flags: kind.as_u16(),
            cmd_len,
            cmd_gpuva,
            stamp_gpuva: if self.stamp_phys != 0 {
                self.stamp_phys
            } else {
                Self::stamp_gpuva_for_queue(queue_id)
            },
            stamp_value,
            reserved: [0; 4],
        };

        // Write real 64-byte AgxWorkQueueEntry into DMA ring memory when bound!
        if self.dma_ring_va != 0 {
            let slot_ptr = (self.dma_ring_va + (slot * size_of::<AgxWorkQueueEntry>()) as u64)
                as *mut AgxWorkQueueEntry;
            unsafe { core::ptr::write_volatile(slot_ptr, entry) };
            fence(Ordering::Release);
        }
        self.last_entry = Some(entry);
        self.write_idx = self.write_idx.wrapping_add(1);
        if stamp_value >= self.next_stamp {
            self.next_stamp = stamp_value.saturating_add(1);
        }
        self.send_msg(RtkitMsg::agx_doorbell(queue_id, cmd_gpuva));
        if !self.core_mailbox.is_live_mmio() {
            // Host / offline simulation mode advances hardware stamp immediately
            self.completed_stamp.fetch_max(stamp_value, Ordering::Release);
            if self.stamp_va != 0 {
                unsafe { core::ptr::write_volatile(self.stamp_va as *mut u64, stamp_value) };
            }
        }
        Ok(())
    }

    pub fn enqueue_work(
        &mut self,
        queue_id: u16,
        cmd_gpuva: u64,
        cmd_len: u32,
        stamp_value: u64,
    ) -> Result<(), HalError> {
        self.enqueue_work_typed(
            queue_id,
            AgxWorkQueueKind::ComputeCdm,
            cmd_gpuva,
            cmd_len,
            stamp_value,
        )
    }

    /// Polls both DMA hardware stamp memory AND incoming `I2A` mailbox completion notifications
    /// (`MBOX_I2A_CONTROL` / `MBOX_I2A_RECV0` / `MBOX_I2A_RECV1`), updating DMA stamp memory and
    /// `completed_stamp` so `poll_stamp()` genuinely completes on real ASC hardware!
    pub fn poll_stamp(&self, target: u64) -> bool {
        // 1. Check direct DMA stamp memory if bound (ASC firmware may stamp LPDDR5X directly).
        if self.stamp_va != 0 {
            fence(Ordering::Acquire);
            let dma_val = unsafe { core::ptr::read_volatile(self.stamp_va as *const u64) };
            if dma_val > 0 {
                self.completed_stamp.fetch_max(dma_val, Ordering::Release);
            }
        }

        // 2. Drain pending ASC -> AP `I2A` mailbox messages for AGX completion stamps.
        if self.core_mailbox.is_live_mmio() {
            for _ in 0..16 {
                let Some(msg) = self.try_recv_msg() else {
                    break;
                };
                if msg.endpoint() == RtkitEndpoint::AgxFirmware.as_u8() {
                    let op = (msg.msg0 >> 56) & 0xFF;
                    let stamp = if op == AGX_MSG_STAMP_COMPLETE {
                        msg.msg0 & 0x0000_FFFF_FFFF_FFFF
                    } else {
                        0
                    };
                    if stamp > 0 {
                        self.completed_stamp.fetch_max(stamp, Ordering::Release);
                        if self.stamp_va != 0 {
                            let cur = unsafe { core::ptr::read_volatile(self.stamp_va as *const u64) };
                            if stamp > cur {
                                unsafe { core::ptr::write_volatile(self.stamp_va as *mut u64, stamp) };
                            }
                        }
                    }
                }
            }
        }

        self.completed_stamp.load(Ordering::Acquire) >= target
    }

    pub fn completed_stamp(&self) -> u64 {
        self.completed_stamp.load(Ordering::Acquire)
    }

    pub const fn last_entry(&self) -> Option<&AgxWorkQueueEntry> {
        self.last_entry.as_ref()
    }
}
