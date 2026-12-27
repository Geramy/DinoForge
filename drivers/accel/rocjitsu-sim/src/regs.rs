//! QEMU `ivshmem-plain` / `ivshmem-doorbell` PCIe/MMIO register definitions and BAR2 shared ring.

use crate::aql_exec::HsaAqlPacket;
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

// QEMU `ivshmem-plain` / `ivshmem-doorbell` PCI IDs for external host `rocjitsu` co-simulation.
pub const IVSHMEM_PCI_VENDOR_ID: u16 = 0x1AF4;
pub const IVSHMEM_PCI_DEVICE_ID: u16 = 0x1110;

// QEMU ivshmem BAR0 MMIO register offsets.
pub const IVSHMEM_REG_INTRMASK: u64 = 0x00;
pub const IVSHMEM_REG_INTRSTATUS: u64 = 0x04;
pub const IVSHMEM_REG_IVPOSITION: u64 = 0x08;
pub const IVSHMEM_REG_DOORBELL: u64 = 0x0C;

/// Magic header for the `rocjitsu` ivshmem BAR2 shared command ring (`"RCJT"`).
pub const ROCJITSU_SHM_MAGIC: [u8; 4] = *b"RCJT";

/// Maximum number of active GPUVM VMO mappings tracked by `RocjitsuSimHw`.
pub const ROCJITSU_MAX_VMOS: usize = 32;

/// Shared-memory ring control block placed at offset 0 of ivshmem BAR2 for host co-simulation.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RocjitsuShmRingHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub queue_depth: u32,
    pub flags: u32,
    pub prod_idx: u64,
    pub cons_idx: u64,
    pub last_cmd_iova: u64,
    pub last_completed_fence: u64,
    pub reserved: [u64; 2],
}

const _: () = assert!(size_of::<RocjitsuShmRingHeader>() == 64);

/// Optional QEMU `ivshmem-plain` / PCI `0x1AF4:0x1110` bridge for external host `rocjitsu`
/// co-simulation over a shared BAR2 AQL ring and BAR0 MMIO doorbell register.
#[derive(Debug, Clone, Copy)]
pub struct RocjitsuPciBridge {
    bar0_mmio: Option<MmioRegion>,
    bar2_shm_virt: u64,
    bar2_shm_len: usize,
    peer_id: u16,
    doorbell_count: u64,
    poll_timeout: u32,
}

impl RocjitsuPciBridge {
    pub const fn new(
        bar0_mmio_virt: Option<u64>,
        bar2_shm_virt: u64,
        bar2_shm_len: usize,
        peer_id: u16,
    ) -> Self {
        Self {
            bar0_mmio: match bar0_mmio_virt {
                Some(va) => Some(MmioRegion::new(va)),
                None => None,
            },
            bar2_shm_virt,
            bar2_shm_len,
            peer_id,
            doorbell_count: 0,
            poll_timeout: 1_000_000,
        }
    }

    pub const fn with_poll_timeout(mut self, poll_timeout: u32) -> Self {
        self.poll_timeout = poll_timeout;
        self
    }

    #[inline]
    pub const fn matches_pci_id(vendor_id: u16, device_id: u16) -> bool {
        vendor_id == IVSHMEM_PCI_VENDOR_ID && device_id == IVSHMEM_PCI_DEVICE_ID
    }

    /// Encodes the ivshmem BAR0 doorbell word: `(peer_id << 16) | vector`.
    #[inline]
    pub const fn encode_doorbell(peer_id: u16, vector: u16) -> u32 {
        ((peer_id as u32) << 16) | (vector as u32)
    }

    /// Rings the ivshmem BAR0 MMIO doorbell (`0x0C`) to wake the host `rocjitsu` simulator.
    pub fn ring_doorbell(&mut self, vector: u16) -> u32 {
        let word = Self::encode_doorbell(self.peer_id, vector);
        if let Some(mmio) = self.bar0_mmio {
            fence(Ordering::Release);
            mmio.write32(IVSHMEM_REG_DOORBELL, word);
        }
        self.doorbell_count = self.doorbell_count.wrapping_add(1);
        word
    }

    /// Reads the local guest ivshmem peer ID from BAR0 `IVPOSITION` (`0x08`).
    pub fn iv_position(&self) -> u32 {
        match self.bar0_mmio {
            Some(mmio) => mmio.read32(IVSHMEM_REG_IVPOSITION),
            None => self.peer_id as u32,
        }
    }

    /// Initializes the shared BAR2 ring header when `bar2_shm_virt` is mapped and large enough.
    ///
    /// # Safety
    /// `bar2_shm_virt` must point to a valid, writable BAR2 shared-memory mapping of at least
    /// `bar2_shm_len` bytes.
    pub unsafe fn init_shared_ring(&self, queue_depth: u32) -> Result<(), HalError> {
        if self.bar2_shm_virt == 0 || self.bar2_shm_len < size_of::<RocjitsuShmRingHeader>() {
            return Err(HalError::NotMapped);
        }
        if (self.bar2_shm_virt as usize) % align_of::<RocjitsuShmRingHeader>() != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let hdr = RocjitsuShmRingHeader {
            magic: ROCJITSU_SHM_MAGIC,
            version: 1,
            queue_depth,
            flags: 0,
            prod_idx: 0,
            cons_idx: 0,
            last_cmd_iova: 0,
            last_completed_fence: 0,
            reserved: [0; 2],
        };
        unsafe {
            core::ptr::write_volatile(self.bar2_shm_virt as *mut RocjitsuShmRingHeader, hdr);
        }
        fence(Ordering::Release);
        Ok(())
    }

    /// Writes a real 64-byte HSA AQL packet + kernargs IOVA into the BAR2 shared ring,
    /// publishes `prod_idx` with a `Release` memory fence, rings BAR0 doorbell (`0x0C`),
    /// and polls `cons_idx` with an `Acquire` memory fence until host co-sim consumes it!
    pub fn submit_aql_packet(
        &mut self,
        queue_id: u16,
        pkt: &HsaAqlPacket,
        cmd_iova: u64,
    ) -> Result<u64, HalError> {
        let hdr_size = size_of::<RocjitsuShmRingHeader>();
        let pkt_size = size_of::<HsaAqlPacket>();
        if self.bar2_shm_virt == 0 || self.bar2_shm_len < hdr_size + pkt_size {
            return Err(HalError::NotMapped);
        }
        let hdr_ptr = self.bar2_shm_virt as *mut RocjitsuShmRingHeader;
        let hdr = unsafe { core::ptr::read_volatile(hdr_ptr) };
        if hdr.magic != ROCJITSU_SHM_MAGIC || hdr.queue_depth == 0 {
            return Err(HalError::NotMapped);
        }
        let max_slots = (self.bar2_shm_len - hdr_size) / pkt_size;
        let depth = (hdr.queue_depth as usize).min(max_slots);
        if depth == 0 {
            return Err(HalError::Exhausted);
        }

        // 1. Write 64B AQL packet into BAR2 shared ring slot `(prod_idx % depth)`.
        let slot = (hdr.prod_idx as usize) % depth;
        let slot_va = self.bar2_shm_virt + (hdr_size + slot * pkt_size) as u64;
        unsafe {
            core::ptr::write_volatile(slot_va as *mut HsaAqlPacket, *pkt);
            let cmd_iova_ptr = core::ptr::addr_of_mut!((*hdr_ptr).last_cmd_iova);
            core::ptr::write_volatile(cmd_iova_ptr, cmd_iova);
        }

        // 2. Release fence, then publish updated `prod_idx` in BAR2 header.
        let new_prod = hdr.prod_idx.wrapping_add(1);
        fence(Ordering::Release);
        unsafe {
            let prod_ptr = core::ptr::addr_of_mut!((*hdr_ptr).prod_idx);
            core::ptr::write_volatile(prod_ptr, new_prod);
        }

        // 3. Ring BAR0 MMIO doorbell `0x0C` to notify host `rocjitsu`.
        let _ = self.ring_doorbell(queue_id);

        // 4. Poll `cons_idx` with Acquire fence until host simulator completes the packet.
        let cons_ptr = unsafe { core::ptr::addr_of!((*hdr_ptr).cons_idx) };
        for _ in 0..self.poll_timeout.max(1) {
            let cons = unsafe { core::ptr::read_volatile(cons_ptr) };
            if cons >= new_prod {
                fence(Ordering::Acquire);
                return Ok(cons);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Reads the host co-simulator's `cons_idx` from BAR2 with an `Acquire` fence.
    pub fn read_cons_idx(&self) -> Option<u64> {
        if self.bar2_shm_virt == 0 || self.bar2_shm_len < size_of::<RocjitsuShmRingHeader>() {
            return None;
        }
        let hdr_ptr = self.bar2_shm_virt as *const RocjitsuShmRingHeader;
        let cons = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*hdr_ptr).cons_idx)) };
        fence(Ordering::Acquire);
        Some(cons)
    }

    pub const fn shared_mem_virt(&self) -> u64 {
        self.bar2_shm_virt
    }

    pub const fn shared_mem_len(&self) -> usize {
        self.bar2_shm_len
    }

    pub const fn doorbell_count(&self) -> u64 {
        self.doorbell_count
    }
}
