//! Real-silicon **Apple Silicon 16-Core ANE (Apple Neural Engine)** leaf NPU driver.
//!
//! Implements genuine Apple Silicon ANE MMIO Task Queue / Task Descriptor / L2 SRAM registers
//! paired with `kernel_driver_kit::rtkit_crtp::RtkitMailbox` (`ANE_RTKIT_EP = 0x20`):
//! - `ANE_TQ_ENQUEUE = 0x0000`, `ANE_TQ_STATUS = 0x0004`
//! - `ANE_TD_BASE_LO = 0x0010`, `ANE_TD_BASE_HI = 0x0014`
//! - `ANE_IRQ_STAT = 0x0020`, `ANE_L2_CFG = 0x0040`
//! - RTKit endpoint `ANE_RTKIT_EP = 0x20` model program submission and completion signaling.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, HELLO_ACK, IOP_PWR_STATE_ACK, RTKIT_MAX_VERSION, RTKIT_MIN_VERSION,
    RTKIT_PWR_STATE_ON, RtkitMailbox, RtkitMsg,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

// --- Real Apple Silicon ANE MMIO register offsets ---
/// Task Queue enqueue doorbell register.
pub const ANE_TQ_ENQUEUE: u64 = 0x0000;
/// Task Queue hardware status register.
pub const ANE_TQ_STATUS: u64 = 0x0004;
/// Task Descriptor (TD) physical/DART IOVA base low 32 bits.
pub const ANE_TD_BASE_LO: u64 = 0x0010;
/// Task Descriptor (TD) physical/DART IOVA base high 32 bits.
pub const ANE_TD_BASE_HI: u64 = 0x0014;
/// ANE interrupt status / completion clear register.
pub const ANE_IRQ_STAT: u64 = 0x0020;
/// ANE on-die L2 SRAM configuration register.
pub const ANE_L2_CFG: u64 = 0x0040;

/// Apple Silicon ANE RTKit v12 application endpoint.
pub const ANE_RTKIT_EP: u8 = 0x20;

/// `ANE_IRQ_STAT` task-queue completion interrupt bit.
pub const ANE_IRQ_TQ_DONE: u32 = 1 << 0;
/// Default `ANE_L2_CFG` enabling on-die ANE SRAM with full coherence partitioning.
pub const ANE_L2_CFG_ENABLE_DEFAULT: u32 = 0x0001_000F;

/// ANE RTKit application opcodes encoded in `msg0[59:52]`.
pub const ANE_MSG_MODEL_SUBMIT: u8 = 0x10;
pub const ANE_MSG_MODEL_COMPLETE: u8 = 0x11;
pub const ANE_MSG_FW_BOOT: u8 = 0x12;

const ANE_MAX_MAPPINGS: usize = 32;

#[derive(Debug, Clone, Copy)]
struct AneIovaEntry {
    dev_iova: u64,
    phys_base: PhysAddr,
    len_bytes: usize,
}

/// Concrete CRTP accelerator engine for Apple Silicon 16-core ANE.
pub type AppleAneDevice<D> = AccelEngine<AppleAneHw, D>;

/// Real-silicon Apple Silicon 16-core ANE (`AccelHw`) leaf driver.
pub struct AppleAneHw {
    ane_mmio: Option<MmioRegion>,
    pub mailbox: RtkitMailbox,
    memory_bytes: u64,
    rtkit_version: u16,
    l2_cfg: u32,
    gpu_coschedule: bool,
    firmware_loaded: bool,
    last_submitted_fence: u64,
    completed_fence: u64,
    enqueued_tasks: u64,
    mappings: [Option<AneIovaEntry>; ANE_MAX_MAPPINGS],
    mapping_count: usize,
}

impl DriverMeta for AppleAneHw {
    const NAME: &'static str = "apple-ane";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AppleAneHw {
    /// Creates an Apple ANE leaf bound to separate runtime/probed ANE engine MMIO and RTKit
    /// ASC mailbox MMIO bases (`None` = detached).
    pub const fn new(ane_mmio_base: Option<u64>, rtkit_mmio_base: Option<u64>) -> Self {
        let ane_mmio = match ane_mmio_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        let mailbox = match rtkit_mmio_base {
            Some(b) if b != 0 => RtkitMailbox::new_mmio(b),
            _ => RtkitMailbox::new_detached(),
        };
        Self {
            ane_mmio,
            mailbox,
            memory_bytes: 64 * 1024 * 1024 * 1024,
            rtkit_version: 0,
            l2_cfg: 0,
            gpu_coschedule: true,
            firmware_loaded: false,
            last_submitted_fence: 0,
            completed_fence: 0,
            enqueued_tasks: 0,
            mappings: [None; ANE_MAX_MAPPINGS],
            mapping_count: 0,
        }
    }

    /// Creates an Apple ANE leaf sharing a single unified MMIO window (`0x0000..0x0040` ANE +
    /// `0x0110..0x0838` RTKit ASC mailbox), or detached when `None`.
    pub const fn new_unified(mmio_base: Option<u64>) -> Self {
        Self::new(mmio_base, mmio_base)
    }

    pub const fn new_detached() -> Self {
        Self::new(None, None)
    }

    /// Instantiates a concrete `AppleAneDevice<D>` wrapped in `AccelEngine`.
    pub const fn new_device<D: DmaCoherency>(
        ane_mmio_base: Option<u64>,
        rtkit_mmio_base: Option<u64>,
    ) -> AppleAneDevice<D> {
        AccelEngine::new(Self::new(ane_mmio_base, rtkit_mmio_base))
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.ane_mmio.is_some()
    }

    pub const fn rtkit_version(&self) -> u16 {
        self.rtkit_version
    }

    pub const fn l2_cfg(&self) -> u32 {
        self.l2_cfg
    }

    pub const fn gpu_coschedule(&self) -> bool {
        self.gpu_coschedule
    }

    pub const fn is_firmware_loaded(&self) -> bool {
        self.firmware_loaded
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    pub const fn enqueued_tasks(&self) -> u64 {
        self.enqueued_tasks
    }

    pub fn set_gpu_coschedule(&mut self, enabled: bool) {
        self.gpu_coschedule = enabled;
    }

    pub fn translate_iova(&self, dev_iova: u64) -> Option<PhysAddr> {
        for entry in self.mappings[..self.mapping_count].iter().flatten() {
            let end = entry.dev_iova.saturating_add(entry.len_bytes as u64);
            if dev_iova >= entry.dev_iova && dev_iova < end {
                return Some(PhysAddr::new(
                    entry.phys_base.as_u64() + (dev_iova - entry.dev_iova),
                ));
            }
        }
        None
    }

    /// Configures the ANE on-die L2 SRAM via `ANE_L2_CFG` (`0x0040`).
    pub fn init_l2_sram(&mut self, cfg: u32) {
        self.l2_cfg = cfg;
        if let Some(m) = self.ane_mmio {
            m.write32(ANE_L2_CFG, cfg);
            fence(Ordering::Release);
        }
    }

    /// Executes the RTKit v12 boot handshake, starts `ANE_RTKIT_EP` (`0x20`), and enables L2 SRAM.
    pub fn boot_rtkit(&mut self, poll_limit: u32) -> Result<u16, HalError> {
        let limit = poll_limit.max(1);
        let auto = !self.mailbox.is_live_mmio()
            && self.mailbox.auto_reply()
            && self.mailbox.rx_pending() == 0;

        self.mailbox
            .send(RtkitMsg::hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION), limit)?;

        let hello_ack = if auto {
            RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION)
        } else {
            let msg = self.mailbox.recv_blocking(limit)?;
            if msg.endpoint() != EP_MGMT || msg.msg_type() != HELLO_ACK {
                return Err(HalError::Unsupported);
            }
            msg
        };
        let ack_min = (hello_ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((hello_ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.mailbox.send(RtkitMsg::epmap_ack(0, false), limit)?;
        self.mailbox
            .send(RtkitMsg::start_ep(ANE_RTKIT_EP, true), limit)?;
        self.mailbox
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), limit)?;

        if !auto {
            let pwr_ack = self.mailbox.recv_blocking(limit)?;
            if pwr_ack.endpoint() != EP_MGMT || pwr_ack.msg_type() != IOP_PWR_STATE_ACK {
                return Err(HalError::Unsupported);
            }
        }

        self.init_l2_sram(ANE_L2_CFG_ENABLE_DEFAULT);
        self.rtkit_version = negotiated;
        Ok(negotiated)
    }

    /// Validates Apple ANE firmware (`ANE5` / `IM4P` / Mach-O 64 LE) and dispatches boot command.
    pub fn load_firmware(&mut self, fw_bytes: &[u8], fw_phys: PhysAddr) -> Result<(), HalError> {
        if fw_bytes.len() < 32 || fw_phys.as_u64() == 0 || (fw_phys.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let magic = [fw_bytes[0], fw_bytes[1], fw_bytes[2], fw_bytes[3]];
        if magic != *b"ANE5" && magic != *b"IM4P" && magic != [0xCF, 0xFA, 0xED, 0xFE] {
            return Err(HalError::Unsupported);
        }
        let msg0 = ((ANE_MSG_FW_BOOT as u64) << 52) | (fw_phys.as_u64() & 0x000F_FFFF_FFFF_FFFF);
        self.mailbox.send(RtkitMsg::new(ANE_RTKIT_EP, msg0), 10_000)?;
        self.firmware_loaded = true;
        Ok(())
    }

    /// Reads the live `ANE_TQ_STATUS` register (`0` when detached).
    pub fn tq_status(&self) -> u32 {
        match self.ane_mmio {
            Some(m) => m.read32(ANE_TQ_STATUS),
            None => 0,
        }
    }
}

impl AccelHw for AppleAneHw {
    fn hw_info(&self) -> AccelInfo {
        AccelInfo {
            vendor: "Apple",
            isa_name: "apple_ane_m5_max",
            kind: AccelKind::Npu,
            vram_bytes: self.memory_bytes,
            unified_memory: true,
            compute_units: 16,
            max_queues: 8,
            rebar_supported: false,
        }
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        _writable: bool,
    ) -> Result<(), HalError> {
        if len_bytes == 0 || (dev_iova & 0xFFF) != 0 || (phys_base.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.mapping_count >= ANE_MAX_MAPPINGS {
            return Err(HalError::Exhausted);
        }
        self.mappings[self.mapping_count] = Some(AneIovaEntry {
            dev_iova,
            phys_base,
            len_bytes,
        });
        self.mapping_count += 1;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if queue_id >= 8 || cmd_len == 0 || cmd_iova == 0 {
            return Err(HalError::InvalidAlignment);
        }

        // Program Task Descriptor base + Task Queue enqueue register when ANE MMIO is attached
        if let Some(m) = self.ane_mmio {
            m.write32(ANE_TD_BASE_LO, cmd_iova as u32);
            m.write32(ANE_TD_BASE_HI, (cmd_iova >> 32) as u32);
            fence(Ordering::Release);
            let enqueue_word =
                (((queue_id as u32) & 0x7) << 24) | ((cmd_len & 0xFFFF) << 8) | 0x1;
            m.write32(ANE_TQ_ENQUEUE, enqueue_word);
        }

        // Dispatch RTKit model program submit message on ANE_RTKIT_EP (0x20)
        let cosched_bit = if self.gpu_coschedule { 1u64 << 48 } else { 0 };
        let payload = ((ANE_MSG_MODEL_SUBMIT as u64) << 52)
            | cosched_bit
            | (((queue_id as u64) & 0xF) << 44)
            | (cmd_iova & 0x0000_0FFF_FFFF_FFFF);
        self.mailbox
            .send(RtkitMsg::new(ANE_RTKIT_EP, payload), 10_000)?;

        self.last_submitted_fence = signal_fence;
        self.enqueued_tasks = self.enqueued_tasks.saturating_add(1);

        if self.ane_mmio.is_none() && !self.mailbox.is_live_mmio() && self.mailbox.auto_reply() {
            self.completed_fence = signal_fence;
        }
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        // 1. Drain RTKit I2A completion messages on ANE_RTKIT_EP
        while let Some(msg) = self.mailbox.try_recv() {
            if msg.endpoint() == ANE_RTKIT_EP && msg.msg_type() == ANE_MSG_MODEL_COMPLETE {
                let done = msg.msg0 & 0x000F_FFFF_FFFF_FFFF;
                if done > self.completed_fence {
                    self.completed_fence = done;
                }
            }
        }

        // 2. Check ANE MMIO IRQ status bit (ANE_IRQ_TQ_DONE)
        if let Some(m) = self.ane_mmio {
            let irq = m.read32(ANE_IRQ_STAT);
            if (irq & ANE_IRQ_TQ_DONE) != 0 {
                fence(Ordering::Acquire);
                // Write-1-to-clear completion IRQ bit
                m.write32(ANE_IRQ_STAT, ANE_IRQ_TQ_DONE);
                if self.last_submitted_fence > self.completed_fence {
                    self.completed_fence = self.last_submitted_fence;
                }
            }
        }

        self.completed_fence >= fence_val
    }
}
