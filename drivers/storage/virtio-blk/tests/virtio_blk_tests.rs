use core::sync::atomic::{AtomicU64, Ordering, fence};
use drv_virtio_blk::{
    QUEUE_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTQ_DESC_F_NEXT, VirtioBlkHw, VirtioBlkReqHeader, VirtqAvail, VirtqDesc,
    VirtqUsed,
};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_hal::{BlockDevice, DmaCoherency, HalError, VirtAddr};

static LAST_CLEANED_VA: AtomicU64 = AtomicU64::new(0);
static LAST_INVALIDATED_VA: AtomicU64 = AtomicU64::new(0);
static COHERENCY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TrackingCoherency;
impl DmaCoherency for TrackingCoherency {
    const COHERENT: bool = false;
    fn clean_for_device(va: VirtAddr, _len: usize) {
        LAST_CLEANED_VA.store(va.as_u64(), Ordering::Release);
    }
    fn invalidate_from_device(va: VirtAddr, _len: usize) {
        LAST_INVALIDATED_VA.store(va.as_u64(), Ordering::Release);
    }
}

fn make_mock_virtio(
    flush_supported: bool,
    read_only: bool,
) -> (
    VirtioBlkHw,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let mut desc = vec![0u8; 4096];
    let mut avail = vec![0u8; 4096];
    let mut used = vec![0u8; 4096];
    let mut notify = vec![0u8; 64];
    let mut io_buf = vec![0u8; 4096];
    let hw = VirtioBlkHw::from_queue_mem(
        VirtQueueMem {
            desc_virt: desc.as_mut_ptr() as u64,
            avail_virt: avail.as_mut_ptr() as u64,
            used_virt: used.as_mut_ptr() as u64,
            notify_virt: notify.as_mut_ptr() as u64,
        },
        io_buf.as_mut_ptr() as u64,
        io_buf.as_mut_ptr() as u64,
        128,
        flush_supported,
        read_only,
    );
    (hw, desc, avail, used, notify, io_buf)
}

#[test]
fn descriptor_slot_rotation_and_flush_chain_work() {
    let _guard = COHERENCY_LOCK.lock().unwrap();
    let (hw, desc, avail, used, _notify, io_buf) = make_mock_virtio(true, false);
    let desc_ptr = desc.as_ptr() as usize;
    let avail_ptr = avail.as_ptr() as usize;
    let used_ptr = used.as_ptr() as usize;
    let io_ptr = io_buf.as_ptr() as usize;
    let mut eng = BlockEngine::<VirtioBlkHw, TrackingCoherency>::new(hw);

    // Spawn a mock VirtIO device thread that processes 3 requests:
    // 1) write_sector (3 descriptors: 0->1->2)
    // 2) read_sector  (3 descriptors: 3->4->5)
    // 3) flush        (2 descriptors: 6->7, req_type=VIRTIO_BLK_T_FLUSH, no data desc)
    let responder = std::thread::spawn(move || {
        let mut seen_avail = 0u16;
        let mut observed = Vec::new();
        let mut sector_store = [0u8; 512];
        while observed.len() < 3 {
            let avail_ref = unsafe { &*(avail_ptr as *const VirtqAvail) };
            let cur_idx = unsafe { core::ptr::read_volatile(&avail_ref.idx) };
            if cur_idx != seen_avail {
                fence(Ordering::Acquire);
                let slot = (seen_avail % QUEUE_SIZE) as usize;
                let head = unsafe { core::ptr::read_volatile(&avail_ref.ring[slot]) };
                let descs = unsafe {
                    core::slice::from_raw_parts(desc_ptr as *const VirtqDesc, QUEUE_SIZE as usize)
                };
                let hdr =
                    unsafe { core::ptr::read_volatile(io_ptr as *const VirtioBlkReqHeader) };
                let mut chain_len = 1usize;
                let mut cur = head;
                while (descs[cur as usize].flags & VIRTQ_DESC_F_NEXT) != 0 {
                    cur = descs[cur as usize].next;
                    chain_len += 1;
                }
                if hdr.req_type == VIRTIO_BLK_T_OUT {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (io_ptr + 512) as *const u8,
                            sector_store.as_mut_ptr(),
                            512,
                        );
                    }
                } else if hdr.req_type == VIRTIO_BLK_T_IN {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            sector_store.as_ptr(),
                            (io_ptr + 512) as *mut u8,
                            512,
                        );
                    }
                }
                unsafe {
                    ((io_ptr + 1024) as *mut u8).write_volatile(0); // VIRTIO_BLK_S_OK
                }
                observed.push((head, hdr.req_type, chain_len));
                seen_avail = seen_avail.wrapping_add(1);
                fence(Ordering::Release);
                let used_ref = unsafe { &mut *(used_ptr as *mut VirtqUsed) };
                unsafe { core::ptr::write_volatile(&mut used_ref.idx, seen_avail) };
            } else {
                std::thread::yield_now();
            }
        }
        observed
    });

    let mut payload = [0u8; 512];
    payload[0..8].copy_from_slice(b"DINO-BLK");
    eng.write_sector(4, &payload).expect("write_sector");
    assert_eq!(LAST_CLEANED_VA.load(Ordering::Acquire), io_ptr as u64);

    let mut out = [0u8; 512];
    eng.read_sector(4, &mut out).expect("read_sector");
    assert_eq!(&out[0..8], b"DINO-BLK");
    assert_eq!(
        LAST_INVALIDATED_VA.load(Ordering::Acquire),
        (io_ptr + 512) as u64
    );

    BlockDevice::flush(&mut eng).expect("flush");
    assert_eq!(eng.flush_count(), 1);
    assert_eq!(eng.hw.next_desc_slot(), 8);

    let observed = responder.join().unwrap();
    assert_eq!(observed[0], (0, VIRTIO_BLK_T_OUT, 3));
    assert_eq!(observed[1], (3, VIRTIO_BLK_T_IN, 3));
    assert_eq!(observed[2], (6, VIRTIO_BLK_T_FLUSH, 2));
}

#[test]
fn read_only_virtio_blk_rejects_writes_and_flush_noop_when_unsupported() {
    let (hw, _desc, _avail, _used, _notify, _io_buf) = make_mock_virtio(false, true);
    let mut eng = BlockEngine::<VirtioBlkHw, TrackingCoherency>::new(hw);
    assert!(eng.hw.is_read_only());
    assert!(!eng.hw.flush_supported());

    let sector = [0x5Au8; 512];
    assert_eq!(eng.write_sector(0, &sector), Err(HalError::Unsupported));
    // Flush succeeds as a no-op when VIRTIO_BLK_F_FLUSH was not negotiated
    assert_eq!(BlockDevice::flush(&mut eng), Ok(()));
    assert_eq!(eng.flush_count(), 1);
}

#[test]
fn dma_bounce_buffer_hook_points_to_real_io_buffer() {
    let (hw, _desc, _avail, _used, _notify, _io_buf) = make_mock_virtio(true, false);
    let expected_dma_va = VirtAddr::new(hw.io_buf_virt() + 512);
    assert_eq!(hw.hw_dma_buf_virt(), Some(expected_dma_va));
    assert_eq!(VIRTIO_BLK_F_RO, 1 << 5);
    assert_eq!(VIRTIO_BLK_F_FLUSH, 1 << 9);
    assert_eq!(VIRTIO_BLK_T_FLUSH, 4);
}

#[test]
fn multi_sector_32k_batches_into_single_virtio_doorbell() {
    let _guard = COHERENCY_LOCK.lock().unwrap();
    let (hw, desc, avail, used, _notify, io_buf) = make_mock_virtio(true, false);
    let mut frames = vec![vec![0u8; 4096]; 8];
    let phys: Vec<u64> = frames.iter_mut().map(|f| f.as_mut_ptr() as u64).collect();
    let virt = phys.clone();
    let hw = hw.with_multi_bufs(&phys, &virt);

    let desc_ptr = desc.as_ptr() as usize;
    let avail_ptr = avail.as_ptr() as usize;
    let used_ptr = used.as_ptr() as usize;
    let io_ptr = io_buf.as_ptr() as usize;
    let mut eng = BlockEngine::<VirtioBlkHw, TrackingCoherency>::new(hw);

    let responder = std::thread::spawn(move || {
        let mut seen_avail = 0u16;
        let mut observed = Vec::new();
        let mut disk = vec![0u8; 128 * 512];
        while observed.len() < 2 {
            let avail_ref = unsafe { &*(avail_ptr as *const VirtqAvail) };
            let cur_idx = unsafe { core::ptr::read_volatile(&avail_ref.idx) };
            if cur_idx != seen_avail {
                fence(Ordering::Acquire);
                let slot = (seen_avail % QUEUE_SIZE) as usize;
                let head = unsafe { core::ptr::read_volatile(&avail_ref.ring[slot]) };
                let descs = unsafe {
                    core::slice::from_raw_parts(desc_ptr as *const VirtqDesc, QUEUE_SIZE as usize)
                };
                let hdr =
                    unsafe { core::ptr::read_volatile(io_ptr as *const VirtioBlkReqHeader) };
                let mut chain_len = 1usize;
                let mut cur = head;
                let mut disk_off = (hdr.sector as usize) * 512;
                let mut total_bytes = 0usize;
                while (descs[cur as usize].flags & VIRTQ_DESC_F_NEXT) != 0 {
                    let next = descs[cur as usize].next;
                    let d = descs[next as usize];
                    if (d.flags & VIRTQ_DESC_F_NEXT) != 0 {
                        if hdr.req_type == VIRTIO_BLK_T_OUT {
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    d.addr as *const u8,
                                    disk.as_mut_ptr().add(disk_off),
                                    d.len as usize,
                                );
                            }
                        } else if hdr.req_type == VIRTIO_BLK_T_IN {
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    disk.as_ptr().add(disk_off),
                                    d.addr as *mut u8,
                                    d.len as usize,
                                );
                            }
                        }
                        disk_off += d.len as usize;
                        total_bytes += d.len as usize;
                    }
                    cur = next;
                    chain_len += 1;
                }
                unsafe {
                    ((io_ptr + 1024) as *mut u8).write_volatile(0);
                }
                observed.push((hdr.req_type, hdr.sector, chain_len, total_bytes));
                seen_avail = seen_avail.wrapping_add(1);
                fence(Ordering::Release);
                let used_ref = unsafe { &mut *(used_ptr as *mut VirtqUsed) };
                unsafe { core::ptr::write_volatile(&mut used_ref.idx, seen_avail) };
            } else {
                std::thread::yield_now();
            }
        }
        observed
    });

    let mut tx = vec![0u8; 32 * 1024];
    for (i, b) in tx.iter_mut().enumerate() {
        *b = ((i * 17 + 3) & 0xFF) as u8;
    }
    eng.write_sectors(16, &tx).expect("write_sectors 32K");

    let mut rx = vec![0u8; 32 * 1024];
    eng.read_sectors(16, &mut rx).expect("read_sectors 32K");
    assert_eq!(rx, tx);

    let observed = responder.join().unwrap();
    assert_eq!(observed.len(), 2);
    // 1 header + 8 x 4K data descriptors + 1 status = 10 descriptors in a SINGLE doorbell per 32K op!
    assert_eq!(observed[0], (VIRTIO_BLK_T_OUT, 16, 10, 32 * 1024));
    assert_eq!(observed[1], (VIRTIO_BLK_T_IN, 16, 10, 32 * 1024));
}
