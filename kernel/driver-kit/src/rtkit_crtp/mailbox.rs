//! RTKit lock-free software mailbox ring and MMIO register transport.

use super::msg::*;
use crate::mmio::MmioRegion;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

/// Dual-mode Apple Silicon ASC/AKF mailbox transport supporting both live MMIO registers and
/// deterministic detached/mock FIFO queues for host tests and bring-up.
pub struct RtkitMailbox {
    mmio: Option<MmioRegion>,
    emulate_doorbell: bool,
    auto_reply: bool,
    tx_log: [RtkitMsg; MAILBOX_RING_DEPTH],
    tx_count: usize,
    rx_queue: [RtkitMsg; MAILBOX_RING_DEPTH],
    rx_head: usize,
    rx_len: usize,
}

impl RtkitMailbox {
    /// Creates a live hardware MMIO mailbox backed by `mmio_base`.
    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self {
            mmio: Some(MmioRegion::new(mmio_base)),
            emulate_doorbell: false,
            auto_reply: false,
            tx_log: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            tx_count: 0,
            rx_queue: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            rx_head: 0,
            rx_len: 0,
        }
    }

    /// Creates a detached/mock mailbox with automatic RTKit v12 synthesis enabled by default.
    pub const fn new_detached() -> Self {
        Self {
            mmio: None,
            emulate_doorbell: false,
            auto_reply: true,
            tx_log: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            tx_count: 0,
            rx_queue: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            rx_head: 0,
            rx_len: 0,
        }
    }

    /// Creates either a live MMIO mailbox (`Some(base)`) or a detached mailbox (`None`).
    pub const fn from_optional_mmio(mmio_base: Option<u64>) -> Self {
        match mmio_base {
            Some(base) => Self::new_mmio(base),
            None => Self::new_detached(),
        }
    }

    pub const fn is_live_mmio(&self) -> bool {
        self.mmio.is_some()
    }

    /// Enables software doorbell latch emulation for RAM-backed mock MMIO windows.
    pub fn set_emulate_doorbell(&mut self, emulate: bool) {
        self.emulate_doorbell = emulate;
    }

    /// Controls whether detached mode automatically synthesizes handshake replies when `rx_queue`
    /// is empty. Disable this in unit tests that manually inject scripted `I2A` replies.
    pub fn set_auto_reply(&mut self, enabled: bool) {
        self.auto_reply = enabled;
    }

    pub const fn auto_reply(&self) -> bool {
        self.auto_reply
    }

    /// Enqueues an incoming `I2A` message into the detached mock receive FIFO.
    pub fn inject_rx(&mut self, msg: RtkitMsg) -> Result<(), HalError> {
        if self.rx_len >= MAILBOX_RING_DEPTH {
            return Err(HalError::Exhausted);
        }
        let tail = (self.rx_head + self.rx_len) % MAILBOX_RING_DEPTH;
        self.rx_queue[tail] = msg;
        self.rx_len += 1;
        Ok(())
    }

    pub const fn rx_pending(&self) -> usize {
        self.rx_len
    }

    pub const fn tx_count(&self) -> usize {
        self.tx_count
    }

    pub fn tx_history(&self) -> &[RtkitMsg] {
        let len = if self.tx_count < MAILBOX_RING_DEPTH {
            self.tx_count
        } else {
            MAILBOX_RING_DEPTH
        };
        &self.tx_log[..len]
    }

    /// Sends one `RtkitMsg` over the `A2I` channel and records it in the TX ring log.
    pub fn send(&mut self, msg: RtkitMsg, poll_limit: u32) -> Result<(), HalError> {
        if let Some(m) = self.mmio {
            let mut ready = false;
            for _ in 0..poll_limit.max(1) {
                if (m.read32(A2I_CONTROL) & CTRL_FULL) == 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(HalError::Exhausted);
            }
            m.write64_lo_hi(A2I_SEND0, msg.msg0);
            fence(Ordering::Release);
            m.write32(A2I_SEND1, msg.msg1);
            fence(Ordering::SeqCst);
            if self.emulate_doorbell {
                m.write32(A2I_CONTROL, CTRL_FULL);
                fence(Ordering::SeqCst);
            }
        }
        let slot = self.tx_count % MAILBOX_RING_DEPTH;
        self.tx_log[slot] = msg;
        self.tx_count = self.tx_count.wrapping_add(1);
        Ok(())
    }

    /// Attempts to pop one `RtkitMsg` from the `I2A` hardware FIFO or mock RX queue.
    pub fn try_recv(&mut self) -> Option<RtkitMsg> {
        if let Some(m) = self.mmio {
            if (m.read32(I2A_CONTROL) & CTRL_EMPTY) != 0 {
                return None;
            }
            fence(Ordering::Acquire);
            let msg0 = m.read64_lo_hi(I2A_RECV0);
            let msg1 = m.read32(I2A_RECV1);
            if self.emulate_doorbell {
                m.write32(I2A_CONTROL, CTRL_EMPTY);
                fence(Ordering::SeqCst);
            }
            return Some(RtkitMsg { msg0, msg1 });
        }

        if self.rx_len == 0 {
            return None;
        }
        let msg = self.rx_queue[self.rx_head];
        self.rx_head = (self.rx_head + 1) % MAILBOX_RING_DEPTH;
        self.rx_len -= 1;
        Some(msg)
    }

    /// Spins up to `poll_limit` iterations waiting for one `I2A` message.
    pub fn recv_blocking(&mut self, poll_limit: u32) -> Result<RtkitMsg, HalError> {
        for _ in 0..poll_limit.max(1) {
            if let Some(msg) = self.try_recv() {
                return Ok(msg);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}
