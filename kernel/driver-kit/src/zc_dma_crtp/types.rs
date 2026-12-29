//! Zero-copy DMA types, IOMMU domain configs, error codes, and trait contracts.

use crate::DriverMeta;
use crate::mmio::MmioRegion;
use crate::net_crtp::IrqWakeSink;
use kernel_hal::{HalError, MemoryType, PageFlags, PhysAddr, VirtAddr};

pub const ZC_PAGE_SIZE: usize = 4096;
/// Page offset mask for 4 KiB pages.
pub const ZC_PAGE_MASK: u64 = (ZC_PAGE_SIZE as u64) - 1;
/// Maximum descriptor ring depth supported without heap allocation.
pub const ZC_MAX_RING_SLOTS: usize = 64;
/// Capacity of the per-channel pre-zeroed RX replenishment page pool.
pub const ZC_RX_POOL_CAP: usize = 16;

/// Default user read-write `PageFlags` used when flipping RX pages into userspace or restoring
/// uncontested TX COW-pinned pages.
pub const ZC_USER_RW_FLAGS: PageFlags = PageFlags {
    readable: true,
    writable: true,
    executable: false,
    user: true,
    global: false,
    mem_type: MemoryType::NormalWriteBack,
};

/// Default user read-only (COW) `PageFlags` applied while a user page is TX-pinned for DMA.
pub const ZC_USER_RO_FLAGS: PageFlags = PageFlags {
    readable: true,
    writable: false,
    executable: false,
    user: true,
    global: false,
    mem_type: MemoryType::NormalWriteBack,
};

/// Hardware IOMMU family backing a zero-copy channel's IOVA domain/stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuBackendKind {
    AmdVi,
    ArmSmmuV3,
    AppleDart,
    DetachedMock,
}

/// Per-channel IOMMU domain/stream and process isolation configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IovaDomainConfig {
    /// Hardware IOMMU domain / stream identifier (`DomID` on AMD-Vi, `StreamID` on SMMUv3, `SID` on Apple DART).
    pub domain_id: u32,
    /// Owning user process ID enforced on all page-flip, TX-pin, and DMA authorization operations.
    pub owner_pid: u32,
    /// Base IOVA of the channel's isolated aperture (must be 4 KiB aligned).
    pub iova_base: u64,
    /// Total byte size of the channel's isolated IOVA aperture.
    pub iova_window_bytes: u64,
    /// IOMMU silicon family.
    pub backend: IommuBackendKind,
}

/// Bus transport binding mode for a zero-copy DMA hardware leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZcTransportMode {
    /// Bound to real hardware MMIO BAR registers and live IOMMU translation.
    LiveMmio { mmio_base: u64 },
    /// Deterministic detached mock-DMA mode for host verification without silicon.
    DetachedMock,
}

/// Lifecycle state of a `ZeroCopyDmaChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZcChannelState {
    /// Live MMIO registers and IOMMU mappings are active.
    LiveBound,
    /// Detached mock-DMA mode is active with real descriptor rings and IOMMU isolation checks.
    DetachedActive,
    /// Channel has been quiesced (IRQs masked, no active TX pins).
    Quiesced,
}

/// Errors returned by zero-copy DMA channel operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZcDmaError {
    InvalidConfig,
    InvalidAlignment,
    OutOfMemory,
    RingFull,
    PageNotMapped,
    PageNotPinned,
    CrossProcessAccessDenied,
    DomainMismatch,
    IovaOutOfDomain,
    IovaNotMapped,
    PermissionDenied,
    InFlightTransactionsActive,
    Hal(HalError),
}

impl From<HalError> for ZcDmaError {
    #[inline]
    fn from(err: HalError) -> Self {
        match err {
            HalError::OutOfMemory => Self::OutOfMemory,
            HalError::InvalidAlignment => Self::InvalidAlignment,
            HalError::NotMapped => Self::PageNotMapped,
            HalError::Exhausted => Self::RingFull,
            other => Self::Hal(other),
        }
    }
}

/// Decoded metadata from a completed hardware RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcRxMeta {
    pub len: u16,
    pub offset: u16,
    pub csum_good: bool,
    pub end_of_packet: bool,
}

/// Flags encoded into a hardware TX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZcTxFlags {
    pub csum_ip: bool,
    pub csum_l4: bool,
    pub end_of_packet: bool,
    pub report_status: bool,
}

/// Hardware interrupt status returned by `ZeroCopyDmaHw::hw_ack_irq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZcIrqStatus {
    pub rx_ready: bool,
    pub tx_done: bool,
    pub iommu_fault: bool,
    pub raw_cause: u32,
}

/// Core-targeting completion wake hint delivered to `ZcIrqWakeSink` without busy-spin polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeTargetHint {
    pub channel_id: usize,
    pub owner_pid: u32,
    pub soonest_release_core: Option<u32>,
    pub rx_completed: u16,
    pub tx_completed: u16,
}

/// Extended zero-`dyn` completion wake sink supporting soonest-release core targeting on top of
/// `IrqWakeSink`.
pub trait ZcIrqWakeSink: IrqWakeSink {
    /// Selects the scheduler core with the soonest release time / lowest wake latency for this
    /// channel and process (`None` lets the scheduler choose any core).
    fn select_soonest_release_core(&self, channel_id: usize, owner_pid: u32) -> Option<u32> {
        let _ = (channel_id, owner_pid);
        None
    }

    /// Dispatches an interrupt completion wakeup to the targeted core without busy-spin polling.
    fn on_zc_completion(&self, hint: WakeTargetHint) {
        if hint.rx_completed > 0 {
            self.wake_rx_waiters(hint.channel_id);
        }
        if hint.tx_completed > 0 {
            self.wake_tx_waiters(hint.channel_id);
        }
    }
}

/// Silicon-specific CRTP leaf trait for zero-copy descriptor-ring DMA hardware.
pub trait ZeroCopyDmaHw: DriverMeta {
    type RxDesc: Copy;
    type TxDesc: Copy;

    const RING_LEN: usize = 32;

    /// Returns whether the hardware leaf starts in live MMIO mode or detached mock-DMA mode.
    fn hw_mode(&self) -> ZcTransportMode;

    /// Optional MMIO window when in live mode.
    fn hw_mmio(&self) -> Option<MmioRegion> {
        match self.hw_mode() {
            ZcTransportMode::LiveMmio { mmio_base } => Some(MmioRegion::new(mmio_base)),
            ZcTransportMode::DetachedMock => None,
        }
    }

    /// Programs the IOMMU-mapped RX/TX descriptor ring base IOVAs and ring length into hardware.
    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError>;

    /// Encodes a hardware RX descriptor targeting 4 KiB page `buf_iova`.
    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc;
    /// Decodes a completed RX descriptor (`None` if still owned by hardware).
    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta>;

    /// Encodes a hardware TX descriptor targeting `buf_iova` for `len` bytes.
    fn encode_tx_desc(buf_iova: u64, len: u16, flags: ZcTxFlags) -> Self::TxDesc;
    /// Returns `true` when hardware has completed DMA-reading the TX descriptor.
    fn tx_desc_done(desc: &Self::TxDesc) -> bool;

    /// Rings hardware RX/TX tail doorbells.
    fn hw_ring_rx_doorbell(&mut self, tail: u16);
    fn hw_ring_tx_doorbell(&mut self, tail: u16);

    /// Unmasks/masks interrupts and acknowledges pending IRQ status.
    fn hw_enable_irqs(&mut self) {}
    fn hw_disable_irqs(&mut self) {}
    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        ZcIrqStatus::default()
    }

    /// Transitions the leaf into live MMIO mode or detached mock mode.
    fn hw_bind_mmio(&mut self, _mmio: MmioRegion) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_detach_mock(&mut self) {}
}

/// Outcome of a zero-copy RX page-flip PTE swap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcRxCompletion {
    /// Physical 4 KiB DMA page that was flipped directly into `user_va`.
    pub phys_addr: PhysAddr,
    /// Channel RX slot IOVA that was unmapped from the IOMMU before handoff to userspace.
    pub slot_iova: u64,
    /// User virtual address whose PTE now maps `phys_addr`.
    pub user_va: VirtAddr,
    /// Packet payload length in bytes.
    pub len: u16,
    /// Byte offset within the 4 KiB page where the packet begins.
    pub offset: u16,
    pub csum_good: bool,
    /// Previous user physical page replaced during the PTE swap (if `user_va` was already mapped).
    pub replaced_user_pa: Option<PhysAddr>,
    /// Always `0` for zero-copy RX page-flip.
    pub bytes_copied: usize,
}

/// Outcome of queuing a zero-copy TX COW-pinned frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcTxSubmission {
    pub slot_idx: usize,
    pub slot_iova: u64,
    pub pinned_pa: PhysAddr,
    /// Always `0` for zero-copy TX COW-pin.
    pub bytes_copied: usize,
}

/// Outcome of handling a user write fault against an actively TX COW-pinned page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcCowFaultResolution {
    pub fault_va: VirtAddr,
    pub old_pinned_pa: PhysAddr,
    pub new_writable_pa: PhysAddr,
}

/// Summary of TX completions processed after a TX-complete IRQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZcTxCompleteSummary {
    pub completed_count: usize,
    pub unpinned_pages: usize,
    pub freed_cow_pages: usize,
    pub restored_rw_pages: usize,
}

/// Cumulative zero-copy I/O telemetry for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZcDmaStats {
    pub rx_page_flips: u64,
    pub rx_pool_hits: u64,
    pub rx_pool_misses: u64,
    pub tx_cow_pins: u64,
    pub tx_cow_fault_splits: u64,
    pub tx_completions: u64,
    pub bytes_copied_fast_path: u64,
    pub iommu_rejections: u64,
    pub irq_wakeups: u64,
}

#[derive(Clone, Copy)]
pub(super) struct TxSlotEntry {
    pub(super) active: bool,
    pub(super) pinned_pa: PhysAddr,
    pub(super) slot_iova: u64,
    pub(super) user_va: VirtAddr,
    pub(super) cow_faulted: bool,
}

impl TxSlotEntry {
    pub(super) const EMPTY: Self = Self {
        active: false,
        pinned_pa: PhysAddr(0),
        slot_iova: 0,
        user_va: VirtAddr(0),
        cow_faulted: false,
    };
}

#[derive(Clone, Copy)]
pub(super) struct CowPinEntry {
    pub(super) active: bool,
    pub(super) phys_addr: PhysAddr,
    pub(super) user_va: VirtAddr,
    pub(super) pin_count: u16,
    pub(super) cow_faulted: bool,
}

impl CowPinEntry {
    pub(super) const EMPTY: Self = Self {
        active: false,
        phys_addr: PhysAddr(0),
        user_va: VirtAddr(0),
        pin_count: 0,
        cow_faulted: false,
    };
}
