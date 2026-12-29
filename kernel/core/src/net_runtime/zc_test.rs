//! Deterministic detached setup and host-test inspection helpers for `VirtioNetZeroCopyChannel`.

use core::sync::atomic::Ordering;

use drv_virtio_net::{
    VIRTIO_NET_ZC_RING_LEN, VirtioNetZcError, VirtioNetZcRxDesc, VirtioNetZcTxDesc,
    VirtioNetZeroCopyChannel, virtio_net_zc_required_iova_bytes,
};
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, ZC_PAGE_SIZE, ZcDmaError, ZcIrqStatus,
};
use kernel_hal::PhysAddr;
use kernel_net::nic::NicOffloads;

use crate::mm::frame::BitmapFrameAllocator;

use super::zc::{
    KernelZcIommu, ZC_NET_RUNTIME, ZC_TX_RECLAIM_PENDING, install_zc_virtio_net,
    runtime_hhdm_and_alloc,
};

pub fn init_zc_virtio_net_detached(
    owner_pid: u32,
    mac: [u8; 6],
    offloads: NicOffloads,
    hhdm_offset: u64,
    alloc: &mut BitmapFrameAllocator,
    backend: IommuBackendKind,
) -> Result<(), VirtioNetZcError> {
    let mut iommu = KernelZcIommu::new(backend);
    let domain = IovaDomainConfig {
        domain_id: 1,
        owner_pid,
        iova_base: 0x0010_0000,
        iova_window_bytes: virtio_net_zc_required_iova_bytes(VIRTIO_NET_ZC_RING_LEN),
        backend,
    };
    let mut ch = VirtioNetZeroCopyChannel::init(
        mac,
        offloads,
        domain,
        hhdm_offset,
        alloc,
        &mut iommu,
        4,
    )?;
    ch.enable_interrupts();
    install_zc_virtio_net(ch, iommu);
    Ok(())
}

pub fn clear_zc_net_for_test() {
    ZC_TX_RECLAIM_PENDING.store(false, Ordering::Release);
    *ZC_NET_RUNTIME.lock() = None;
}

pub fn zc_inject_rx_frame_for_test(frame: &[u8], has_virtio_hdr: bool) -> bool {
    let Some((hhdm_offset, _)) = runtime_hhdm_and_alloc().ok() else {
        return false;
    };
    let mut guard = ZC_NET_RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return false;
    };
    let (_, rx_ring_virt) = rt.channel.inner.ring_virts();
    let ring_len = rt.channel.inner.ring_len();
    for idx in 0..ring_len {
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const VirtioNetZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[idx])
        };
        if !desc.done {
            let Some(pa) = rt.channel.inner.rx_slot_phys(idx) else {
                return false;
            };
            let n = frame.len().min(ZC_PAGE_SIZE);
            let dst = hhdm_offset.wrapping_add(pa.as_u64()) as *mut u8;
            unsafe {
                core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, n);
                let ring_mut = core::slice::from_raw_parts_mut(
                    rx_ring_virt as *mut VirtioNetZcRxDesc,
                    ring_len,
                );
                ring_mut[idx].total_len = n as u16;
                ring_mut[idx].payload_offset = 0;
                ring_mut[idx].has_virtio_hdr = has_virtio_hdr;
                ring_mut[idx].done = true;
            }
            rt.channel.inner.hw.set_pending_irq(ZcIrqStatus {
                rx_ready: true,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 1,
            });
            return true;
        }
    }
    false
}

pub fn zc_mark_tx_done_for_test(max_count: usize) -> usize {
    let mut guard = ZC_NET_RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return 0;
    };
    let (tx_ring_virt, _) = rt.channel.inner.ring_virts();
    let ring_len = rt.channel.inner.ring_len();
    let mut marked = 0usize;
    for idx in 0..ring_len {
        if marked >= max_count {
            break;
        }
        unsafe {
            let ring =
                core::slice::from_raw_parts_mut(tx_ring_virt as *mut VirtioNetZcTxDesc, ring_len);
            if ring[idx].len != 0 && !ring[idx].done {
                ring[idx].done = true;
                marked += 1;
            }
        }
    }
    if marked > 0 {
        rt.channel.inner.hw.set_pending_irq(ZcIrqStatus {
            rx_ready: false,
            tx_done: true,
            iommu_fault: false,
            raw_cause: 1,
        });
    }
    marked
}

pub fn zc_authorize_dma_for_test(
    caller_pid: u32,
    domain_id: u32,
    iova: u64,
    len: usize,
    write: bool,
) -> Result<PhysAddr, VirtioNetZcError> {
    let mut guard = ZC_NET_RUNTIME.lock();
    let rt = guard
        .as_mut()
        .ok_or(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig))?;
    Ok(rt
        .channel
        .inner
        .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
}
