//! Shared `#![no_std]` CRTP Zero-Copy Wi-Fi 6E/7/8 Engine (`WifiZcHw`, `WifiZeroCopyChannel`).
//!
//! Built directly on `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Direct-to-VMO Hardware-Decrypted RX**: After silicon WPA3 GCMP-256 / CCMP decryption &
//!   A-MSDU de-aggregation, swaps the completed 4 KiB RX page straight into the user socket VMO
//!   PTE (`0` `sk_buff`/bounce copies!).
//! - **Direct TX VMO COW-Pin**: COW-pins outgoing user socket VMO pages read-only (`0` copies)
//!   with hardware encryption offload metadata and concurrent user-write COW split safety.
//! - **Strict Kernel-Only MLME Ring Isolation**: IEEE 802.11 Management (`0b00`), Control (`0b01`),
//!   and Null-Data frames are intercepted into a kernel-only ring and scrubbed from DMA pages so
//!   they can NEVER be mapped or leaked into user VMOs.
//! - **Interrupt Wakeups**: MSI-X / IRQ completion wakeups dispatched via `ZcIrqWakeSink` with
//!   Soonest-Release Core Targeting (zero busy-spin).


mod types;
pub use types::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode, ZcTxCompleteSummary, ZcTxFlags, ZeroCopyDmaChannel, 
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr,
};

/// Shared `#![no_std]` zero-copy Wi-Fi channel wrapping `ZeroCopyDmaChannel<Hw, D, I, RING_CAP>`
/// with hardware crypto offload, A-MSDU zero-copy de-aggregation, and kernel-only MLME isolation.
pub struct WifiZeroCopyChannel<
    Hw: WifiZcHw,
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = WIFI_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<Hw, D, I, RING_CAP>,
    mlme_ring: [MlmeKernelFrame; WIFI_MLME_RING_LEN],
    mlme_head: usize,
    mlme_tail: usize,
    mlme_len: usize,
    mlme_intercepted_count: u64,
    rx_head_shadow: usize,
    require_hw_decrypt: bool,
}

impl<Hw: WifiZcHw, D: DmaCoherency, I: Iommu, const RING_CAP: usize>
    WifiZeroCopyChannel<Hw, D, I, RING_CAP>
{
    pub fn init<FA: FrameAllocator>(
        hw: Hw,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, WifiZcError> {
        let inner = ZeroCopyDmaChannel::init(
            hw,
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        Ok(Self {
            inner,
            mlme_ring: [MlmeKernelFrame::EMPTY; WIFI_MLME_RING_LEN],
            mlme_head: 0,
            mlme_tail: 0,
            mlme_len: 0,
            mlme_intercepted_count: 0,
            rx_head_shadow: 0,
            require_hw_decrypt: false,
        })
    }

    #[inline]
    pub const fn state(&self) -> ZcChannelState {
        self.inner.state()
    }

    #[inline]
    pub const fn transport_mode(&self) -> ZcTransportMode {
        self.inner.transport_mode()
    }

    #[inline]
    pub const fn stats(&self) -> ZcDmaStats {
        self.inner.stats()
    }

    #[inline]
    pub const fn mlme_pending(&self) -> usize {
        self.mlme_len
    }

    #[inline]
    pub const fn mlme_intercepted_count(&self) -> u64 {
        self.mlme_intercepted_count
    }

    pub fn set_require_hw_decrypt(&mut self, require: bool) {
        self.require_hw_decrypt = require;
    }

    pub fn set_hw_cipher(&mut self, cipher: WifiHwCipher) {
        self.inner.hw.hw_set_cipher(cipher);
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), WifiZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), WifiZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), WifiZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Pops one kernel-only MLME management/control frame (never mapped into user VMOs).
    pub fn pop_mlme_kernel_frame(&mut self) -> Option<MlmeKernelFrame> {
        if self.mlme_len == 0 {
            return None;
        }
        let item = self.mlme_ring[self.mlme_head];
        self.mlme_ring[self.mlme_head] = MlmeKernelFrame::EMPTY;
        self.mlme_head = (self.mlme_head + 1) % WIFI_MLME_RING_LEN;
        self.mlme_len -= 1;
        Some(item)
    }

    /// Polls one completed RX frame:
    /// - If it is an IEEE 802.11 Management, Control, or Null frame (`is_mlme` or FC check),
    ///   strictly isolates it into the kernel-only `mlme_ring`, zeroes the DMA page, re-arms the
    ///   RX descriptor, and returns `Err(WifiZcError::MlmeFrameIsolated)` (NEVER leaks to user VMO!).
    /// - If it is a hardware-decrypted 802.11 Data / A-MSDU frame, swaps the 4 KiB DMA page
    ///   straight into `user_vmo_va` via `poll_rx_page_flip` (`0` bounce copies!).
    #[allow(clippy::too_many_arguments)]
    pub fn poll_rx_data_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<WifiZcRxDataCompletion>, WifiZcError> {
        if caller_pid != self.inner.domain().owner_pid {
            return Err(WifiZcError::Dma(ZcDmaError::CrossProcessAccessDenied));
        }
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let desc = unsafe {
            let ring = core::slice::from_raw_parts(rx_ring_virt as *const WifiZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        if !desc.done {
            return Ok(None);
        }

        let rx_pa = self
            .inner
            .rx_slot_phys(head_idx)
            .ok_or(WifiZcError::Dma(ZcDmaError::InvalidConfig))?;
        let rx_va = hhdm_offset.wrapping_add(rx_pa.as_u64());
        let frame_len = (desc.len as usize).min(ZC_PAGE_SIZE);
        let frame_slice = unsafe { core::slice::from_raw_parts(rx_va as *const u8, frame_len) };

        let class = classify_dot11_frame(frame_slice);
        let is_mlme = desc.is_mlme
            || matches!(
                class,
                None | Some(
                    Dot11FrameClass::Management
                        | Dot11FrameClass::Control
                        | Dot11FrameClass::DataNull
                )
            );

        if is_mlme {
            // Strictly isolate into kernel-only MLME ring, scrub the DMA page, and re-arm RX slot!
            let mut mlme = MlmeKernelFrame::EMPTY;
            mlme.valid = true;
            mlme.class = class.unwrap_or(Dot11FrameClass::Management);
            mlme.mlo_link_id = desc.mlo_link_id;
            let copy_len = frame_len.min(WIFI_MLME_MAX_BYTES);
            mlme.len = copy_len as u16;
            mlme.bytes[..copy_len].copy_from_slice(&frame_slice[..copy_len]);

            if self.mlme_len < WIFI_MLME_RING_LEN {
                self.mlme_ring[self.mlme_tail] = mlme;
                self.mlme_tail = (self.mlme_tail + 1) % WIFI_MLME_RING_LEN;
                self.mlme_len += 1;
            }
            self.mlme_intercepted_count = self.mlme_intercepted_count.saturating_add(1);

            // Scrub DMA page so MLME bytes are never exposed even in reused pools.
            unsafe {
                core::ptr::write_bytes(rx_va as *mut u8, 0, ZC_PAGE_SIZE);
                let ring_mut =
                    core::slice::from_raw_parts_mut(rx_ring_virt as *mut WifiZcRxDesc, ring_len);
                let slot_iova = self.inner.rx_slot_iova(head_idx);
                core::ptr::write_volatile(
                    &mut ring_mut[head_idx],
                    Hw::encode_rx_desc(slot_iova),
                );
            }
            fence(Ordering::Release);
            self.inner.hw.hw_ring_rx_doorbell(head_idx as u16);
            return Err(WifiZcError::MlmeFrameIsolated);
        }

        if (self.require_hw_decrypt && !desc.hw_decrypted) || (desc.hw_decrypted && !desc.crypto_ok)
        {
            return Err(WifiZcError::HwDecryptFailed);
        }

        let Some(dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            user_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )? else {
            return Ok(None);
        };
        self.rx_head_shadow = (head_idx + 1) % ring_len;

        Ok(Some(WifiZcRxDataCompletion {
            dma,
            mlo_link_id: desc.mlo_link_id,
            tid: desc.tid,
            hw_decrypted: desc.hw_decrypted,
            amsdu_count: desc.amsdu_count,
            amsdu_spans: desc.amsdu_spans,
        }))
    }

    /// Direct TX VMO COW-pin DMA submission for outgoing 802.11 Data frames (`0` payload bytes
    /// copied) with hardware encryption offload (WPA3 GCMP-256 / CCMP).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_tx_data_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        offset: usize,
        len: usize,
        mlo_link_id: u8,
        tid: u8,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<WifiZcTxSubmission, WifiZcError> {
        // Validate outgoing frame class from user page BEFORE pinning: never allow userspace
        // to inject raw MLME Management/Control frames via user TX VMO!
        if caller_pid != self.inner.domain().owner_pid {
            return Err(WifiZcError::Dma(ZcDmaError::CrossProcessAccessDenied));
        }
        if len < 2 || offset.saturating_add(len) > ZC_PAGE_SIZE {
            return Err(WifiZcError::InvalidDot11Frame);
        }
        let user_pa = pt
            .translate(VirtAddr::new(user_vmo_va.as_u64() & !0xFFF))
            .ok_or(WifiZcError::Dma(ZcDmaError::PageNotMapped))?;
        let hdr_ptr = hhdm_offset
            .wrapping_add(user_pa.as_u64())
            .wrapping_add(offset as u64) as *const u8;
        let hdr_slice = unsafe { core::slice::from_raw_parts(hdr_ptr, len.min(28)) };
        match classify_dot11_frame(hdr_slice) {
            Some(Dot11FrameClass::Data { .. }) => {}
            Some(
                Dot11FrameClass::Management
                | Dot11FrameClass::Control
                | Dot11FrameClass::DataNull,
            ) => return Err(WifiZcError::MlmeFrameIsolated),
            None => return Err(WifiZcError::InvalidDot11Frame),
        }

        let dma = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_vmo_va,
            offset,
            len,
            ZcTxFlags {
                end_of_packet: true,
                report_status: true,
                ..ZcTxFlags::default()
            },
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;

        let cipher = self.inner.hw.hw_cipher();
        let txd = self.inner.hw.hw_encode_txd(
            dma.slot_iova + offset as u64,
            len as u16,
            mlo_link_id,
            tid,
            cipher,
        );
        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut WifiZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(&mut ring[dma.slot_idx], txd);
        }
        fence(Ordering::Release);

        Ok(WifiZcTxSubmission {
            dma,
            mlo_link_id,
            tid,
            cipher,
        })
    }

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, WifiZcError> {
        Ok(self.inner.handle_tx_cow_write_fault(
            caller_pid,
            fault_va,
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )?)
    }

    pub fn reclaim_tx_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, WifiZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        self.inner.on_irq_targeted(wake, channel_id)
    }

    pub fn authorize_dma_access(
        &mut self,
        caller_pid: u32,
        domain_id: u32,
        iova: u64,
        len: usize,
        write: bool,
    ) -> Result<PhysAddr, WifiZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
